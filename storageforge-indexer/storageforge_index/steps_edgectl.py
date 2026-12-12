"""The edge controller's own plan steps (SF Edge phase 7): what the deploy wizard's plan (edgedeploy.py) is made of, beside edge-exit,
edge-site, edge-dnat and the Proxmox VE and runtime steps that exist already. Not lab-tested.

    edge-controller   on a host: the edge controller, its sign-in service and its proxy as the compose project sf-edge, from images
                      (composefiles.controller_compose). It trusts this controller's public key as its admin client (`admin trust`),
                      makes the edge network on the port the plan chose when there is none, and writes the one-time token of a node
                      that runs on the same host into that host's secrets folder (never a command line, a plan or a log), for the
                      edge-exit or edge-site step after it. It prints the address, the key fingerprint and the certificate's SHA-256,
                      which the controller pins (on_output). absent: `docker compose down`, the volumes kept
    edge-enrol        in this controller: a node's one-time token from the edge controller (a signed admin request), put in the vault
                      for that node's host and step only, which the host's run then takes on its stdin. A site is added with its
                      allow list first. A node that is enrolled already is left alone
    edge-configure    in this controller, after the nodes' runs: each exit's public address, and the optional first resource (its
                      exit, its target on a site, its access rule), as plans on the edge controller. It waits for the exits to join
    edge-backup       in this controller: the edge controller's encrypted backup, pulled now (before a removal)
    edge-forget       in this controller: the connection is forgotten (the last step of a removal); the backups stay

The controller steps' host is edge:controller. Their requests are signed with this controller's key from the vault; the edge
controller audits each as admin:main.
"""
from __future__ import annotations

import base64
import re
import shlex
import time

from . import changes, edgeconnection, steps_tunnels
from .changes import F
from storageforge_edge.composefiles import CONTROLLER_PROJECT, DOMAIN, EDGE_URL, IMAGE, NEVER, controller_compose

HOST = 'edge:controller'
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
CTL_ARGS = ('domain', 'bind', 'port', 'url', 'wg_port', 'nodes', 'state')
CTL_DIR = '/etc/storageforge-edge'
PIN = re.compile(r'^EDGE-CONTROLLER-PIN url=(\S+) EDGE-IDENT fingerprint=([0-9a-f]{64}) tls=([0-9a-f]{64}) port=([0-9]*)\s*$', re.M)
WAIT = 300

# No apostrophes: the script text is checked for values that could end a quoted word.
BASH = r"""
# ── the edge controller, as a compose service ───────────────────────
t_edge_controller() { local domain=$1 bind=$2 port=$3 url=$4 wgport=$5 nodes=$6 state=${7:-present} compose64=${8:-} key64=${9:-} d=${SF_EDGE_DIR:-/etc/storageforge-edge} compose want e i n name kind tok f line
  compose=$d/compose.yml
  if ! command -v docker >/dev/null; then
    if [[ $state == absent ]]; then ok "Docker is not installed, so no edge controller runs here from it"; return 0; fi
    conflict "Docker is not installed: the edge controller runs as a compose service. Install Docker first (runtime-install)"; return 0
  fi
  if [[ $state == absent ]]; then
    if [[ ! -e $compose ]]; then ok "no edge controller started by a plan is here"; return 0; fi
    act "stop the edge controller and remove its compose file. Its volumes stay, with its keys and database: a backup was taken first" || return 0
    if ! docker compose -p sf-edge -f "$compose" down >/dev/null 2>&1; then conflict "docker compose down failed: docker compose -p sf-edge -f $compose down says why"; return 0; fi
    rm -f "$compose"
    ok "the edge controller no longer runs here. Its volumes stay (sf-edge_data, sf-edge_tls, sf-edge_authelia)"
    return 0
  fi
  docker compose version >/dev/null 2>&1 || { conflict "the docker compose plugin is not installed"; return 0; }
  if [[ -n $(docker ps -q --filter label=com.docker.compose.project=storageforge-edge 2>/dev/null) ]]; then
    conflict "an edge controller installed by hand runs here (compose project storageforge-edge): adopt it under Edge instead of deploying another"; return 0
  fi
  want=$(printf "%s" "$compose64" | base64 -d) || { conflict "the compose file did not come whole"; return 0; }
  e="docker compose -p sf-edge -f $compose exec -T edge storageforge-edge"
  if [[ -e $compose && $(cat "$compose") == "$want" ]] && $e healthcheck >/dev/null 2>&1; then
    ok "the edge controller runs here, for $url"
  else
    act "run the edge controller for $url as the compose project sf-edge, from $compose: its page and API on $bind:$port only, its keys made in its own volumes" || return 0
    mkdir -p "$d" && chmod 0700 "$d" || { conflict "could not make $d"; return 0; }
    ( umask 077; printf "%s\n" "$want" >"$compose.new" ) && mv -f "$compose.new" "$compose" || { rm -f "$compose.new"; conflict "could not write $compose"; return 0; }
    if ! docker compose -p sf-edge -f "$compose" up -d >/dev/null 2>&1; then
      conflict "docker compose up failed: docker compose -p sf-edge -f $compose up -d says why (an image this host cannot pull is the usual reason)"; return 0
    fi
    for i in $(seq 1 60); do $e healthcheck >/dev/null 2>&1 && break; sleep "${SF_EDGE_WAIT:-5}"; done
    $e healthcheck >/dev/null 2>&1 || { conflict "the edge controller did not become healthy: docker compose -p sf-edge logs edge says why"; return 0; }
    ok "the edge controller runs here, for $url"
  fi
  if ((APPLY)); then
    line=$(printf "%s" "$key64" | base64 -d | $e admin trust main --key-file - 2>&1) || { conflict "it would not trust this controller: $line"; return 0; }
    ok "$line"
    if [[ -n $wgport ]] && $e ident | grep -q "port=$"; then
      $e net create --port "$wgport" >/dev/null 2>&1 || { conflict "the edge network could not be made on port $wgport"; return 0; }
      ok "the edge network is made, its WireGuard on udp $wgport"
    fi
    for n in $nodes; do
      name=${n%%:*}; kind=${n#*:}
      tok=$($e node-token "$name" --kind "$kind" 2>/dev/null) || { conflict "no token for $name"; return 0; }
      if [[ -n $tok ]]; then
        f=$(tun_secret_file "edge-token-$name"); mkdir -p "${f%/*}" && chmod 0700 "${f%/*}"
        ( umask 077; printf "%s\n" "$tok" >"$f" ); tok=
        ok "a one-time token for $kind $name, which runs on this host too, is in a file only root reads"
      else
        ok "$kind $name is enrolled already"
      fi
    done
    line=$($e ident) || { conflict "the edge controller did not say who it is"; return 0; }
    echo "EDGE-CONTROLLER-PIN url=$url $line"
  else
    missing "would: trust this controller as its admin client, make the edge network on udp ${wgport:-its port} when there is none, and a token for each node on this host"
  fi
}
"""


# ── edge-controller ──────────────────────────────────────────────────
def _images(conn) -> tuple[str, str]:
    from . import __version__
    imgs = edgeconnection.alerts.get_setting(conn, 'edge.images') if conn is not None else None
    imgs = imgs if isinstance(imgs, dict) else {}
    return imgs.get('edge') or f'storageforge-edge:{__version__}', imgs.get('proxy') or f'storageforge-edgeproxy:{__version__}'


def local_nodes(p: dict) -> list[tuple[str, str]]:
    out = []
    for w in str(p.get('nodes') or '').split():
        name, _, kind = w.partition(':')
        if NAME.fullmatch(name) and kind in ('exit', 'site'):
            out.append((name, kind))
    return out


def _ctl_args(conn, t) -> list[str]:
    p = t.get('params') or {}
    if p.get('state') == 'absent':
        return ['', '']
    image, proxy = _images(conn)
    try:
        text = controller_compose(p['domain'], p['bind'], int(p['port']), image, proxy, p.get('tls_names') or '')
    except (KeyError, ValueError, TypeError):
        return ['', '']
    key = edgeconnection.admin_public(conn) if conn is not None else None
    return [base64.b64encode(text.encode()).decode(), edgeconnection.admin_public_text(key) if key else '']


def _check_ctl(conn, c, h, p, say):
    if p['state'] == 'absent':
        say('warn', f'stops the edge controller on {h["name"]}: its nodes keep serving what they have, but nothing changes until it runs again. '
                    'Its volumes stay; the main controller keeps its backups')
        return
    if not DOMAIN.fullmatch(p.get('domain') or ''):
        say('crit', 'the domain is the name browsers and nodes reach the edge controller by, such as edge.example.net')
    try:
        port = int(p.get('port') or 0)
    except (TypeError, ValueError):
        port = 0
    if not 1024 <= port <= 65535 or port in NEVER:
        say('crit', 'the port is 1024 to 65535 (8470 by default)')
    if not EDGE_URL.fullmatch(p.get('url') or ''):
        say('crit', 'the address nodes reach it at is https://address:port')
    for name, kind in local_nodes(p):
        say('note', f'{kind} {name} runs on this host too: its one-time token is made here and written to a file only root reads, for the step that runs it')
    if conn is not None and not edgeconnection.admin_public(conn):
        say('crit', 'this controller has no key for the edge controller yet: plan it again from the Edge wizard, which makes one')
    image, proxy = _images(conn)
    if not IMAGE.fullmatch(image) or not IMAGE.fullmatch(proxy):
        say('crit', 'the edge controller\'s images are not image names (setting edge.images)')
    say('note', f'pulls {image} and {proxy} (and the sign-in service\'s image, pinned by digest): the host must be able to pull them')
    if conn is not None:
        from . import netfacts
        net = netfacts.reading(conn, h['name']) or {}
        busy = [x for x in net.get('listeners') or [] if x.get('proto', '').startswith('tcp') and x.get('port') == port]
        if busy:
            say('crit', f'tcp {port} is in use on {h["name"]} already ({busy[0].get("process") or "a process"}): choose another port')
    bind = p.get('bind') or '127.0.0.1'
    if bind in ('0.0.0.0', '::'):
        say('warn', f'publishes its page and API on every address of {h["name"]}, port {port}: the page is behind the sign-in service with a second factor, '
                    'and the nodes\' API takes only signed requests; a firewall in front should still allow only the nodes and you')
    say('note', 'it trusts this controller\'s public key as its admin client (signed requests, no token) and prints its fingerprint and certificate\'s '
                'SHA-256, which this controller pins. Its own admins are users of its sign-in service: make the first with `authelia user add` there')


def _on_ctl_output(db, host: str, tasks: list[dict], output: str) -> None:
    m = None
    for m in PIN.finditer(output or ''):
        pass
    if not m:
        return
    from . import deploy
    with deploy.hook_conn(db) as c:
        row = edgeconnection.pin_deployed(c, m[1], m[2], m[3], 'system', host=host)
        if m[4]:
            row['network_port'] = int(m[4])
            edgeconnection._save(c, row, 'system')


def _ansible(fn: str, args: tuple, more=None):
    def render(t, conn=None):
        words = changes.words_of(t['params'], args) + (more(conn, t) if more else [])
        call = ' '.join(shlex.quote(w) for w in words)
        return changes.shell_task(t, steps_tunnels.HEAD + steps_tunnels.BASH + BASH + f'\n{fn} {call}\n')
    return render


# ── the steps run in this controller ─────────────────────────────────
def _say(out: list, level: str, text: str) -> None:
    out.append(f'  {level:<9} {text}\n')


def _status(db, conn) -> dict:
    return edgeconnection.refresh(db, conn)


def _enrolled(st: dict, name: str) -> bool:
    return any(n.get('name') == name for n in st.get('nodes') or [])


def _check_enrol(conn, c, h, p, say):
    if p.get('kind') not in ('exit', 'site'):
        say('crit', 'the kind is exit or site')
    if not NAME.fullmatch(p.get('node') or ''):
        say('crit', 'the node\'s name is lower-case letters, digits and -')
    say('note', f'asks the edge controller for a one-time token for {p.get("kind")} {p.get("node")} (a signed request), and puts it in the vault as '
                f'{p.get("secret")}, released only to {p.get("target")} for its {"edge-exit" if p.get("kind") == "exit" else "edge-site"} step. '
                'Nothing is asked for a node that is enrolled already')
    if conn is not None and not edgeconnection.get(conn):
        say('note', 'no edge controller is connected yet: the plan\'s edge-controller step pins it before this runs')


def run_enrol(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    from .vault import Vault
    p = t['params']
    out.append(f'\n{_title_enrol(p)}\n')
    step = 'edge-exit' if p['kind'] == 'exit' else 'edge-site'
    allow = [w for w in str(p.get('allow') or '').split() if w]
    try:
        st = _status(db, conn)
        if _enrolled(st, p['node']):
            _say(out, 'ok', f'{p["kind"]} {p["node"]} is enrolled already')
            if p['kind'] == 'site' and allow:
                site = next((s for s in st.get('sites') or [] if s.get('name') == p['node']), None)
                if site is not None and sorted(site.get('allowed') or []) != sorted(allow) and mode == 'apply':
                    edgeconnection.plan(db, conn, 'site-allow', {'name': p['node'], 'allowed': allow})
                    _say(out, '->', f'site {p["node"]} now allows {", ".join(allow)}')
            return 0
        if mode != 'apply':
            _say(out, 'missing', f'would: ask the edge controller for a one-time token for {p["kind"]} {p["node"]}, into the vault for {p["target"]}')
            return 0
        if p['kind'] == 'site' and not any(s.get('name') == p['node'] for s in st.get('sites') or []):
            got = edgeconnection.plan(db, conn, 'site-add', {'name': p['node'], 'allowed': allow})
        else:
            got = edgeconnection.plan(db, conn, 'token-new', {'name': p['node'], 'kind': p['kind'], 'replace': False})
        token = (got.get('shown_once') or {}).get('token')
        if not token:
            _say(out, 'conflict', 'the edge controller gave no token')
            return 1
        try:
            with Vault(db, conn).unlock() as v:
                v.store_credential(p['secret'], 'secret', token, policy={'hosts': [p['target']], 'steps': [step]},
                                   made={'origin': 'given', 'created_at': int(time.time())})
        finally:
            token = None
        _say(out, '->', f'a one-time token for {p["kind"]} {p["node"]} is in the vault as {p["secret"]}, for {p["target"]} only; it is good for 24 hours')
        return 0
    except edgeconnection.EdgeConnError as exc:
        _say(out, 'conflict', str(exc))
        return 1


def _title_enrol(p):
    return f'Enrol {p.get("kind")} {p.get("node")} with the edge controller'


def _endpoints(p: dict) -> list[tuple[str, str]]:
    out = []
    for w in str(p.get('endpoints') or '').split():
        name, _, addr = w.partition('=')
        if NAME.fullmatch(name) and addr:
            out.append((name, addr))
    return out


RULES = ('none', 'public', 'addresses')


def first_rules(p: dict) -> list[dict]:
    rule = p.get('rule') or 'none'
    if rule == 'public':
        return [{'action': 'allow', 'match': {'source': ['any']}, 'note': 'set by the deploy wizard: everyone'}]
    if rule == 'addresses':
        return [{'action': 'allow', 'match': {'source': [w for w in str(p.get('sources') or '').split() if w]}}]
    return []


def _check_configure(conn, c, h, p, say):
    eps = _endpoints(p)
    for name, addr in eps:
        say('note', f'sites call exit {name} at {addr}')
    if p.get('resource'):
        say('note', f'adds resource {p["resource"]} ({p.get("domain")}) served from exit {p.get("exit")}'
                    + (f', standby {p["standby"]}' if p.get('standby') else '')
                    + (f', forwarding to {p.get("address")}:{p.get("port")} on site {p.get("site")}' if p.get('site') else ''))
        if p.get('rule') == 'public':
            say('warn', f'{p.get("domain")} is open to everyone on the internet, behind the WAF: narrow its rule on the edge controller\'s page when it should not be')
        elif (p.get('rule') or 'none') == 'none':
            say('note', 'with no access rule the resource serves nobody (deny by default): add one on the edge controller\'s page')
    say('note', f'waits up to {p.get("wait") or WAIT} seconds for the exits to join, then makes each change as a plan on the edge controller, audited there')


def run_configure(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    p = t['params']
    out.append('\nSet up the edge controller\'s exits and first resource\n')
    exits = [n for n, _ in _endpoints(p)] + [x for x in (p.get('exit'), p.get('standby')) if x]
    try:
        st = _status(db, conn)
        if mode != 'apply':
            missing = [x for x in dict.fromkeys(exits) if not _enrolled(st, x)]
            _say(out, 'missing', 'would: ' + (f'wait for {", ".join(missing)} to join, then ' if missing else '')
                 + 'set each exit\'s public address' + (f' and add resource {p["resource"]}' if p.get('resource') else ''))
            return 0
        deadline = time.time() + int(p.get('wait') or WAIT)
        while any(not _enrolled(st, x) for x in exits) and time.time() < deadline:
            time.sleep(5)
            st = _status(db, conn)
        late = [x for x in dict.fromkeys(exits) if not _enrolled(st, x)]
        if late:
            _say(out, 'conflict', f'{", ".join(late)} did not join within {int(p.get("wait") or WAIT)} seconds: see the exit\'s container logs, then run this plan again')
            return 1
        for name, addr in _endpoints(p):
            _done(out, db, conn, 'exit-endpoint', {'name': name, 'endpoint': addr}, f'sites call exit {name} at {addr}')
        if p.get('resource'):
            have = {r['name'] for r in st.get('resources') or []}
            if p['resource'] not in have:
                params = {'name': p['resource'], 'domain': p.get('domain'), 'protocol': p.get('protocol') or 'https'}
                _done(out, db, conn, 'resource-add', params, f'resource {p["resource"]} for {p.get("domain")}')
            _done(out, db, conn, 'resource-exit', {'name': p['resource'], 'exit': p.get('exit'), 'standby': p.get('standby') or None},
                  f'{p["resource"]} is served from {p.get("exit")}')
            if p.get('site'):
                _done(out, db, conn, 'target-add', {'resource': p['resource'], 'site': p['site'], 'address': p.get('address'), 'port': int(p.get('port') or 0)},
                      f'{p["resource"]} forwards to {p.get("address")}:{p.get("port")} on site {p["site"]}')
            rules = first_rules(p)
            if rules:
                _done(out, db, conn, 'rules-set', {'resource': p['resource'], 'rules': rules}, f'{p["resource"]} has its first access rule')
        return 0
    except edgeconnection.EdgeConnError as exc:
        _say(out, 'conflict', str(exc))
        return 1


def _done(out, db, conn, kind, params, said):
    """One plan on the edge controller; one that changes nothing is fine (a rerun)."""
    try:
        edgeconnection.plan(db, conn, kind, params)
        _say(out, '->', said)
    except edgeconnection.EdgeConnError as exc:
        text = str(exc)
        if 'changes nothing' in text or 'already' in text:
            _say(out, 'ok', said + ' (already)')
            return
        raise


def _check_backup(conn, c, h, p, say):
    say('note', 'pulls the edge controller\'s encrypted backup now and keeps it with this controller\'s backups (edge/), before anything is removed')


def run_backup(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    out.append('\nKeep a backup of the edge controller\n')
    if mode != 'apply':
        _say(out, 'missing', 'would: pull the edge controller\'s encrypted backup')
        return 0
    try:
        rec = edgeconnection.pull_backup(db, conn)
    except edgeconnection.EdgeConnError as exc:
        _say(out, 'conflict', f'{exc}: nothing is removed without a backup')
        return 1
    _say(out, '->', f'kept {rec["path"]} ({rec["size"]} bytes)')
    return 0


def _check_forget(conn, c, h, p, say):
    say('warn', 'forgets the edge controller here: its status, findings and exposure leave this controller\'s views. Its backups and the vault\'s key stay')


def run_forget(db, conn, plan: dict, t: dict, mode: str, actor: str, out: list) -> int:
    out.append('\nForget the edge controller\n')
    if mode != 'apply':
        _say(out, 'missing', 'would: forget the edge controller (its backups stay)')
        return 0
    edgeconnection.forget(conn, actor)
    _say(out, '->', 'the edge controller is forgotten; its backups stay in the backups folder, under edge/')
    return 0


def _no_ansible(t, conn=None):
    raise ValueError('this step runs in the controller itself, through the edge controller\'s API: not in a playbook')


changes.CHECKS['edgerule'] = re.compile(r'none|public|addresses')
changes.register('edge-controller', {'group': 'Network', 'label': 'Run the edge controller (not lab-tested)', 'fields': [
    F('domain', 'text', 'The name browsers and nodes use', required=True, placeholder='edge.example.net'),
    F('bind', 'ipv4', 'Published on (address)', required=True, default='127.0.0.1', placeholder='0.0.0.0'),
    F('port', 'number', 'Port', required=True, default='8470'),
    F('url', 'text', 'The address nodes reach it at', required=True, placeholder='https://edge.example.net:8470'),
    F('wg_port', 'number', 'The edge network\'s WireGuard port (made when there is none)', placeholder='53311'),
    F('nodes', 'text', 'Nodes on this host too (name:exit or name:site)', placeholder='exit1:exit'),
    F('state', 'choice', 'Run or remove', options=['present', 'absent'], default='present')],
    'help': 'Runs the edge controller, its sign-in service and its proxy as a compose service, trusts this controller as its admin client and '
            'pins it here. Removing it keeps its volumes.'},
    CTL_ARGS, lambda p: 'Stop the edge controller' if p['state'] == 'absent' else f'Run the edge controller for {p.get("url") or "its nodes"}',
    _check_ctl, _ansible('t_edge_controller', CTL_ARGS, _ctl_args), args_of=_ctl_args)
changes.EXTRA['edge-controller']['on_output'] = _on_ctl_output
changes.MAKES_SECRET['edge-controller'] = lambda t: [f'edge-token-{n}' for n, _ in local_nodes(t.get('params') or {})] \
    if (t.get('params') or {}).get('state') != 'absent' else []

changes.register('edge-enrol', {'group': 'Network', 'label': 'Enrol an edge node (not lab-tested)', 'fields': [
    F('node', 'name', 'Node', required=True, placeholder='exit1'),
    F('kind', 'choice', 'Kind', options=['exit', 'site'], default='exit'),
    F('allow', 'text', 'A site\'s allow list (address:port[/udp], space-separated)', placeholder='192.168.1.10:443'),
    F('secret', 'name', 'Vault secret for its token', required=True, placeholder='edge-token-exit1'),
    F('target', 'host', 'The host it runs on', required=True, placeholder='exit1')],
    'help': 'Runs in this controller: a one-time token for the node from the edge controller, into the vault for its host only.'},
    ('node', 'kind', 'allow', 'secret', 'target'), _title_enrol, _check_enrol, _no_ansible)
changes.CONTROLLER['edge-enrol'] = run_enrol
changes.register('edge-configure', {'group': 'Network', 'label': 'Set up edge exits and a first resource (not lab-tested)', 'fields': [
    F('endpoints', 'text', 'Exits\' public addresses (name=address, space-separated)', placeholder='exit1=203.0.113.7'),
    F('resource', 'name', 'First resource (optional)', placeholder='files'),
    F('domain', 'text', 'Its domain', placeholder='files.example.org'),
    F('protocol', 'choice', 'Protocol', options=['https', 'http'], default='https'),
    F('exit', 'name', 'Its exit', placeholder='exit1'), F('standby', 'name', 'Its standby exit', placeholder='exit2'),
    F('site', 'name', 'Its site', placeholder='home'), F('address', 'ipv4', 'Target address', placeholder='192.168.1.10'),
    F('port', 'number', 'Target port', placeholder='443'),
    F('rule', 'edgerule', 'Access rule (none, public or addresses)', default='none'),
    F('sources', 'text', 'Addresses it allows (with addresses)', placeholder='198.51.100.0/24'),
    F('wait', 'number', 'Seconds to wait for the exits to join', default=str(WAIT))],
    'help': 'Runs in this controller, after the exits started: their public addresses and the optional first resource, as plans on the edge controller.'},
    ('endpoints', 'resource', 'domain', 'protocol', 'exit', 'standby', 'site', 'address', 'port', 'rule', 'sources', 'wait'),
    lambda p: 'Set up the edge exits' + (f' and resource {p["resource"]}' if p.get('resource') else ''), _check_configure, _no_ansible)
changes.CONTROLLER['edge-configure'] = run_configure
changes.register('edge-backup', {'group': 'Network', 'label': 'Keep a backup of the edge controller (not lab-tested)', 'fields': [],
    'help': 'Runs in this controller: the edge controller\'s encrypted backup, pulled now.'},
    (), lambda p: 'Keep a backup of the edge controller', _check_backup, _no_ansible)
changes.CONTROLLER['edge-backup'] = run_backup
changes.register('edge-forget', {'group': 'Network', 'label': 'Forget the edge controller (not lab-tested)', 'fields': [],
    'help': 'Runs in this controller: the last step of removing the edge. Its backups stay.'},
    (), lambda p: 'Forget the edge controller', _check_forget, _no_ansible)
changes.CONTROLLER['edge-forget'] = run_forget
changes.EXTRA_BASH.append(BASH)
