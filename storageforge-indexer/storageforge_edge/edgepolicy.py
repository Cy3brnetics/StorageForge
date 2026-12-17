"""Layered edge policies, resource defaults, node routing permissions and per-resource PIN/password auth.

Every request reaching a service is evaluated through all active policy layers before hitting the target:

    1. Master rule-set       scope 'master'       global policy across the whole edge network
    2. Entrance / exit node  scope 'exit:<name>'  rules for traffic entering that public exit node
    3. Site / egress node    scope 'site:<name>'  rules for traffic leaving through that site connector
    4. Resource rules        edge_rules           per-resource rules (with optional defaults for new resources)

If a request breaks ANY layer (any layer returns deny or close), the edge network drops it before it hits the service.
An empty upper layer passes through so existing configurations behave identically until policies are configured.
A layer with only deny rules drops matches and passes everything else; a layer with any allow rule is default-deny.

Routing permissions (edge_node_permissions):
    - Each exit (entrance) node may be restricted (mode='allowlist') to specific sites and/or resources.
    - Each site (egress) node may be restricted (mode='allowlist') to specific exits and/or resources
      (in addition to its existing allowed_targets_json target allow list).
    - Enforced at plan time (resource-exit, target-add), at WireGuard link generation (edgenet.links),
      at exit compilation (edgeexits._site_targets, exit_files), and at the site connector firewall
      (edgesites.site_files -> targets.conf -> nftables + nginx stream).

Per-resource PIN / password auth (exitpin.py):
    - pin-set hashes the secret immediately with scrypt when planned; plaintext is never stored in
      edge_plans, edge_resources, edge_audit or bundles.
    - Rotating or clearing a resource's PIN changes pin_version and invalidates all active cookies.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time

from storageforge_index import accessrules

from . import compile_nginx as cn, exitpin, store, tokens

DEFAULTS_KEY = 'resource_defaults'
MASTER_SCOPE = 'master'
DEFAULTS_SCOPE = 'defaults'
KINDS = ('pin-set', 'policy-rules-set', 'resource-defaults-set', 'node-permissions-set')
PUBLISHES = ('pin-set', 'policy-rules-set', 'node-permissions-set')
PERMISSION = {
    'pin-set': 'change',
    'policy-rules-set': 'settings',
    'resource-defaults-set': 'settings',
    'node-permissions-set': 'settings',
}
MODES = ('all', 'allowlist')
DEFAULT_PROFILES = ('', 'public', 'authenticated', 'groups', 'pin')
RESOURCE_NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')


class PolicyError(ValueError):
    """A policy, default, permission or PIN change that cannot be taken."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── scopes and policy rules ──────────────────────────────────────────
def exit_scope(name: str) -> str:
    return f'exit:{name}'


def site_scope(name: str) -> str:
    return f'site:{name}'


def parse_scope(conn: sqlite3.Connection, scope: str) -> tuple[str, str]:
    """Validate a policy rule scope ('master', 'defaults', 'exit:<name>', 'site:<name>') and return (kind, target)."""
    if not isinstance(scope, str):
        raise PolicyError('scope must be master, defaults, exit:<name> or site:<name>')
    s = scope.strip()
    if s in (MASTER_SCOPE, DEFAULTS_SCOPE):
        return s, ''
    kind, sep, name = s.partition(':')
    if not sep or kind not in ('exit', 'site') or not tokens.NAME.fullmatch(name):
        raise PolicyError('scope must be master, defaults, exit:<name> or site:<name>')
    if kind == 'exit':
        if not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (name,)).fetchone():
            raise PolicyError(f'no exit {name} is enrolled', 404)
    else:
        row = conn.execute("SELECT state FROM edge_sites WHERE name = ?", (name,)).fetchone()
        node = conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'site'", (name,)).fetchone()
        if (not row or row[0] == 'retired') and not node:
            raise PolicyError(f'no active site {name}', 404)
    return kind, name


def scope_label(scope: str) -> str:
    if scope == MASTER_SCOPE:
        return 'master rule-set (every resource and node)'
    if scope == DEFAULTS_SCOPE:
        return 'resource default rules (inherited by new resources)'
    kind, _, name = scope.partition(':')
    if kind == 'exit':
        return f'entrance / exit node {name} rules'
    if kind == 'site':
        return f'site node {name} rules'
    return scope


def rules_of(conn: sqlite3.Connection, scope: str) -> list[dict]:
    rows = conn.execute('SELECT rule_json FROM edge_policy_rules WHERE scope = ? ORDER BY position', (scope,)).fetchall()
    return [json.loads(r[0]) for r in rows]


def set_rules(conn: sqlite3.Connection, scope: str, rules: list[dict]) -> None:
    conn.execute('DELETE FROM edge_policy_rules WHERE scope = ?', (scope,))
    for i, r in enumerate(rules, 1):
        conn.execute('INSERT INTO edge_policy_rules (scope, position, rule_json) VALUES (?, ?, ?)',
                     (scope, i, json.dumps(r, sort_keys=True)))


def check_rules(conn: sqlite3.Connection, rules, lists: dict | None = None, layer: bool = True) -> list[dict]:
    from . import edgeexits
    try:
        out = accessrules.validate_rules(rules, 'http', lists if lists is not None else edgeexits.lists_of(conn))
        if layer:
            cn.layer_subject(out, 'policy')
        return out
    except (accessrules.AccessError, cn.CompileError) as exc:
        raise PolicyError(str(exc)) from None


def layer_summary(rules: list[dict], scope: str = MASTER_SCOPE) -> str:
    if not rules:
        if scope == DEFAULTS_SCOPE:
            return 'no default rules (new resources deny by default)'
        return 'no extra rules (passes through to lower layers)'
    allows = [r for r in rules if r['action'] in accessrules.ALLOWS]
    n = len(rules)
    s = '' if n == 1 else 's'
    if scope == DEFAULTS_SCOPE:
        return cn.access_summary(rules, 'none')
    if not allows:
        return f'{n} deny rule{s} (blocks matches, passes everything else)'
    return f'{n} rule{s} (must match an allow rule, else denied)'


def list_used_by_policies(conn: sqlite3.Connection, list_name: str) -> list[str]:
    out = set()
    for scope, raw in conn.execute('SELECT scope, rule_json FROM edge_policy_rules').fetchall():
        if f'@{list_name}' in ((json.loads(raw).get('match') or {}).get('source') or []):
            out.add(f'policy:{scope}')
    return sorted(out)


def check_lists_against_policies(conn: sqlite3.Connection, lists: dict) -> None:
    for (scope,) in conn.execute('SELECT DISTINCT scope FROM edge_policy_rules ORDER BY scope').fetchall():
        check_rules(conn, rules_of(conn, scope), lists, layer=scope != DEFAULTS_SCOPE)


def policy_layers_for(conn: sqlite3.Connection, exit_name: str | None = None,
                      sites: list[str] | set[str] | None = None, via: list[str] | None = None) -> list[dict]:
    """Ordered non-empty policy layers that apply before a resource's own rules: master -> exit -> site(s)."""
    layers: list[dict] = []
    master = rules_of(conn, MASTER_SCOPE)
    if master:
        layers.append({'name': MASTER_SCOPE, 'rules': master})
    # via: the exits a relayed request passes on to. They see the first exit's address, not the visitor's, so it applies their rules
    for x in dict.fromkeys([*([exit_name] if exit_name else []), *(via or [])]):
        er = rules_of(conn, exit_scope(x))
        if er:
            layers.append({'name': exit_scope(x), 'rules': er})
    for s in sorted(set(sites or ())):
        sr = rules_of(conn, site_scope(s))
        if sr:
            layers.append({'name': site_scope(s), 'rules': sr})
    return layers


# ── site-connector L4 / time enforcement ─────────────────────────────
def site_firewall_policy(conn: sqlite3.Connection, site_name: str) -> dict:
    """What the site connector's own firewall can enforce before traffic hits a LAN target:
        block_all: True when a site rule unambiguously denies all traffic (e.g. first rule is unconditional deny from any,
                   or the site has allow rules that cannot match any network traffic).
        windows:   list of (days_list, hours_str) when all site allow rules share pure time/day constraints
                   so nftables enforces the schedule directly on the site connector as defense in depth.
    """
    rules = rules_of(conn, site_scope(site_name))
    if not rules:
        return {'block_all': False, 'windows': []}
    # Unconditional deny at top blocks all forwarding on the site connector immediately.
    first = rules[0]
    m0 = first.get('match') or {}
    if first['action'] == 'deny':
        src = m0.get('source') or []
        other = {k: v for k, v in m0.items() if k != 'source' and v not in (None, '', [])}
        if (not src or 'any' in src) and not other:
            return {'block_all': True, 'windows': []}
    allows = [r for r in rules if r['action'] in accessrules.ALLOWS]
    if not allows:
        return {'block_all': False, 'windows': []}
    # Extract pure time windows if every allow rule has days or hours and no rule precedes them with a time-free allow.
    windows: list[dict] = []
    for r in allows:
        m = r.get('match') or {}
        if not m.get('days') and not m.get('hours'):
            return {'block_all': False, 'windows': []}
        w = {'days': list(m.get('days') or []), 'hours': m.get('hours') or ''}
        if w not in windows:
            windows.append(w)
    return {'block_all': False, 'windows': windows}


# ── resource defaults ────────────────────────────────────────────────
DEFAULT_SETTINGS = {
    'waf_mode': 'block',
    'paranoia': 1,
    'rate_limit': cn.DEFAULT_RATE,
    'balance': 'round_robin',
    'login': 'none',
    'profile': '',
    'profile_groups': [],
}


def resource_defaults(conn: sqlite3.Connection) -> dict:
    try:
        raw = json.loads(store.get_setting(conn, DEFAULTS_KEY) or '{}')
        if not isinstance(raw, dict):
            raw = {}
    except ValueError:
        raw = {}
    out = dict(DEFAULT_SETTINGS)
    for k in DEFAULT_SETTINGS:
        if k in raw:
            out[k] = raw[k]
    out['rules'] = rules_of(conn, DEFAULTS_SCOPE)
    return out


def check_resource_defaults(conn: sqlite3.Connection, p: dict) -> dict:
    cur = resource_defaults(conn)
    out = {k: cur[k] for k in DEFAULT_SETTINGS}
    if 'waf_mode' in p and p['waf_mode'] is not None:
        if p['waf_mode'] not in ('block', 'detect'):
            raise PolicyError('default WAF mode is block or detect')
        out['waf_mode'] = p['waf_mode']
    if 'paranoia' in p and p['paranoia'] is not None:
        if isinstance(p['paranoia'], bool) or type(p['paranoia']) is not int or not 1 <= p['paranoia'] <= 4:
            raise PolicyError('default WAF paranoia is 1 to 4')
        out['paranoia'] = p['paranoia']
    if 'rate_limit' in p and p['rate_limit'] is not None:
        try:
            out['rate_limit'] = cn.rate(p['rate_limit'])[0]
        except cn.CompileError as exc:
            raise PolicyError(str(exc)) from None
    if 'balance' in p and p['balance'] is not None:
        if p['balance'] not in cn.BALANCES:
            raise PolicyError(f'default balance is one of {", ".join(cn.BALANCES)}')
        out['balance'] = p['balance']
    if 'login' in p and p['login'] is not None:
        if p['login'] not in ('none', 'authelia', 'pin'):
            raise PolicyError('default login is none, authelia or pin')
        out['login'] = p['login']
    if 'profile' in p and p['profile'] is not None:
        prof = str(p['profile']).strip()
        if prof not in DEFAULT_PROFILES:
            raise PolicyError('default profile is empty, public, authenticated, groups or pin')
        out['profile'] = prof
    if 'profile_groups' in p and p['profile_groups'] is not None:
        raw_g = p['profile_groups']
        if isinstance(raw_g, str):
            raw_g = [x for x in re.split(r'[\s,]+', raw_g) if x]
        if not isinstance(raw_g, list):
            raise PolicyError('default profile groups must be a list')
        groups = []
        for g in raw_g:
            s = str(g).strip()
            if not s:
                continue
            if not accessrules.WORD.fullmatch(s):
                raise PolicyError(f'invalid group name {s[:40]!r}')
            if s not in groups:
                groups.append(s)
        out['profile_groups'] = groups
    if out['profile'] == 'groups' and not out['profile_groups']:
        raise PolicyError('default profile groups requires at least one allowed group')
    if out['profile'] != 'groups':
        out['profile_groups'] = []
    if out['profile'] == 'public':
        out['login'] = 'none'
    elif out['profile'] in ('authenticated', 'groups'):
        out['login'] = 'authelia'
    elif out['profile'] == 'pin':
        out['login'] = 'pin'
    rules = check_rules(conn, p['rules'], layer=False) if 'rules' in p and p['rules'] is not None else cur['rules']
    return {**out, 'rules': rules}


def defaults_rules_for_protocol(conn: sqlite3.Connection, protocol: str) -> list[dict]:
    """The default rules for a new resource, all of them or none. A TCP or UDP resource cannot have a sign-in, a PIN or a rule by
    path: taking only the rules that fit would leave its allow rules without what narrowed them, so it starts with none (deny)."""
    rules = rules_of(conn, DEFAULTS_SCOPE)
    if protocol in cn.HTTP_PROTOCOLS:
        return rules
    d = resource_defaults(conn)
    if d['login'] != 'none' or d['profile'] not in ('', 'public'):
        return []
    try:
        return [accessrules.validate(r, protocol, None) for r in rules]
    except accessrules.AccessError:
        return []


# ── node routing permissions ─────────────────────────────────────────
def node_permissions(conn: sqlite3.Connection, node: str, kind: str | None = None) -> dict:
    row = conn.execute(
        'SELECT node, kind, mode, allowed_sites_json, allowed_resources_json, allowed_exits_json, updated_at, updated_by '
        'FROM edge_node_permissions WHERE node = ?', (node,)).fetchone()
    if row:
        return {
            'node': row[0], 'kind': row[1], 'mode': row[2],
            'allowed_sites': json.loads(row[3] or '[]'),
            'allowed_resources': json.loads(row[4] or '[]'),
            'allowed_exits': json.loads(row[5] or '[]'),
            'updated_at': row[6], 'updated_by': row[7],
        }
    return {
        'node': node, 'kind': kind or 'exit', 'mode': 'all',
        'allowed_sites': [], 'allowed_resources': [], 'allowed_exits': [],
        'updated_at': None, 'updated_by': None,
    }


def _clean_names(raw, what: str, regex=tokens.NAME) -> list[str]:
    if raw is None or raw == '':
        return []
    if isinstance(raw, str):
        raw = [x for x in re.split(r'[\s,]+', raw) if x]
    if not isinstance(raw, list):
        raise PolicyError(f'{what} must be a list')
    out = []
    for item in raw:
        s = str(item).strip()
        if not s:
            continue
        if not regex.fullmatch(s):
            raise PolicyError(f'{what}: invalid name {s[:40]!r}')
        if s not in out:
            out.append(s)
    return sorted(out)


def check_node_permissions(conn: sqlite3.Connection, p: dict) -> dict:
    kind = p.get('kind')
    if kind not in ('exit', 'site'):
        raise PolicyError('kind must be exit or site')
    node = str(p.get('node') or '').strip()
    if not tokens.NAME.fullmatch(node):
        raise PolicyError('node must be a valid node name')
    parse_scope(conn, f'{kind}:{node}')
    mode = p.get('mode') or 'all'
    if mode not in MODES:
        raise PolicyError('mode must be all or allowlist')
    sites = _clean_names(p.get('allowed_sites'), 'allowed_sites') if kind == 'exit' else []
    exits = _clean_names(p.get('allowed_exits'), 'allowed_exits') if kind == 'site' else []
    resources = _clean_names(p.get('allowed_resources'), 'allowed_resources', RESOURCE_NAME)
    if mode == 'all':
        sites, exits, resources = [], [], []
    known_sites = {r[0] for r in conn.execute("SELECT name FROM edge_sites WHERE state != 'retired'").fetchall()} | \
                  {r[0] for r in conn.execute("SELECT name FROM edge_nodes WHERE kind = 'site'").fetchall()}
    known_exits = {r[0] for r in conn.execute("SELECT name FROM edge_nodes WHERE kind = 'exit'").fetchall()}
    known_res = {r[0] for r in conn.execute('SELECT name FROM edge_resources').fetchall()}
    for s in sites:
        if s not in known_sites:
            raise PolicyError(f'no active site {s}')
    for x in exits:
        if x not in known_exits:
            raise PolicyError(f'no enrolled exit {x}')
    for r in resources:
        if r not in known_res:
            raise PolicyError(f'no resource {r}')
    return {'node': node, 'kind': kind, 'mode': mode, 'allowed_sites': sites, 'allowed_resources': resources, 'allowed_exits': exits}


def set_node_permissions(conn: sqlite3.Connection, rec: dict, actor: str, now: int) -> None:
    if rec['mode'] == 'all':
        conn.execute('DELETE FROM edge_node_permissions WHERE node = ?', (rec['node'],))
        return
    conn.execute(
        'INSERT INTO edge_node_permissions (node, kind, mode, allowed_sites_json, allowed_resources_json, allowed_exits_json, updated_at, updated_by) '
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?) '
        'ON CONFLICT (node) DO UPDATE SET kind = excluded.kind, mode = excluded.mode, '
        'allowed_sites_json = excluded.allowed_sites_json, allowed_resources_json = excluded.allowed_resources_json, '
        'allowed_exits_json = excluded.allowed_exits_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by',
        (rec['node'], rec['kind'], rec['mode'], json.dumps(rec['allowed_sites']),
         json.dumps(rec['allowed_resources']), json.dumps(rec['allowed_exits']), now, actor))


def exit_may_route_resource(conn: sqlite3.Connection, exit_name: str, resource: str) -> tuple[bool, str]:
    """Whether an entrance / exit node has permission to route traffic for this resource."""
    ep = node_permissions(conn, exit_name, 'exit')
    if ep['mode'] != 'allowlist':
        return True, ''
    if not ep['allowed_resources'] and not ep['allowed_sites']:
        return False, f'exit {exit_name} is restricted and has no permitted sites or resources'
    if ep['allowed_resources'] and resource not in ep['allowed_resources']:
        return False, f'exit {exit_name} does not have permission to route to resource {resource}'
    return True, ''


def exit_may_route_site(conn: sqlite3.Connection, exit_name: str, site_name: str, resource: str | None = None) -> tuple[bool, str]:
    """Whether an exit node may route to a site (and optional resource), checking BOTH exit and site permissions."""
    ep = node_permissions(conn, exit_name, 'exit')
    if ep['mode'] == 'allowlist':
        if not ep['allowed_sites'] and not ep['allowed_resources']:
            return False, f'exit {exit_name} is restricted and has no permitted sites or resources'
        if ep['allowed_sites'] and site_name not in ep['allowed_sites']:
            return False, f'exit {exit_name} does not have permission to route to site {site_name}'
        if resource and ep['allowed_resources'] and resource not in ep['allowed_resources']:
            return False, f'exit {exit_name} does not have permission to route to resource {resource}'
    sp = node_permissions(conn, site_name, 'site')
    if sp['mode'] == 'allowlist':
        if not sp['allowed_exits'] and not sp['allowed_resources']:
            return False, f'site {site_name} is restricted and allows no exits or resources'
        if sp['allowed_exits'] and exit_name not in sp['allowed_exits']:
            return False, f'site {site_name} does not permit exit {exit_name}'
        if resource and sp['allowed_resources'] and resource not in sp['allowed_resources']:
            return False, f'site {site_name} does not permit resource {resource}'
    return True, ''


def site_may_serve_resource(conn: sqlite3.Connection, site_name: str, resource: str) -> tuple[bool, str]:
    sp = node_permissions(conn, site_name, 'site')
    if sp['mode'] != 'allowlist':
        return True, ''
    if not sp['allowed_exits'] and not sp['allowed_resources']:
        return False, f'site {site_name} is restricted and allows no exits or resources'
    if sp['allowed_resources'] and resource not in sp['allowed_resources']:
        return False, f'site {site_name} does not permit resource {resource}'
    return True, ''


def routing_blocks_for_resource(conn: sqlite3.Connection, resource: str) -> list[str]:
    """Human-readable notes when a resource's assigned exits or targets are currently blocked by node routing permissions."""
    from . import edgesites, resourceexits
    notes: list[str] = []
    exits = resourceexits.names_of(conn, resource)
    targets = edgesites.targets(conn, resource=resource)
    sites = sorted({t['site'] for t in targets})
    for ex in exits:
        ok, why = exit_may_route_resource(conn, ex, resource)
        if not ok:
            notes.append(why)
            continue
        for s in sites:
            ok2, why2 = exit_may_route_site(conn, ex, s, resource)
            if not ok2:
                notes.append(why2)
    return notes


def remove_node(conn: sqlite3.Connection, node: str, kind: str) -> None:
    """Clean up rules and permissions when a node is removed or retired."""
    conn.execute('DELETE FROM edge_policy_rules WHERE scope = ?', (f'{kind}:{node}',))
    conn.execute('DELETE FROM edge_node_permissions WHERE node = ?', (node,))


# ── per-resource PIN info ────────────────────────────────────────────
def pin_info(conn: sqlite3.Connection, resource: str) -> dict | None:
    row = conn.execute('SELECT protocol, login, pin_hash, pin_version, pin_ttl, pin_label FROM edge_resources WHERE name = ?',
                       (resource,)).fetchone()
    if not row:
        return None
    return {
        'protocol': row[0],
        'login': row[1],
        'set': bool(row[2]),
        'hash': row[2],
        'version': row[3],
        'ttl': int(row[4] or exitpin.DEFAULT_TTL),
        'label': row[5] or '',
    }


# ── plans integration ────────────────────────────────────────────────
def _perm_diff(rec: dict) -> dict:
    if rec['mode'] == 'all':
        return {'mode': 'all (unrestricted)'}
    out = {'mode': 'allowlist (restricted)'}
    if rec['kind'] == 'exit':
        out['permitted sites'] = rec['allowed_sites'] or '(none)'
    else:
        out['permitted exits'] = rec['allowed_exits'] or '(none)'
    out['permitted resources'] = rec['allowed_resources'] or '(none)'
    if not rec['allowed_sites'] and not rec['allowed_exits'] and not rec['allowed_resources']:
        out['effect'] = 'blocks all routing until at least one site, exit or resource is permitted'
    return out


def _defaults_diff(conn: sqlite3.Connection, d: dict) -> dict:
    from . import edgeexits
    return {
        'WAF mode': d['waf_mode'],
        'WAF paranoia': d['paranoia'],
        'rate limit': d['rate_limit'],
        'balance': d['balance'],
        'login': d['login'],
        'profile': d['profile'] or '(deny by default)',
        **({'profile groups': d['profile_groups']} if d['profile_groups'] else {}),
        'default rules': [f'{i}. {edgeexits.rule_text(r)}' for i, r in enumerate(d['rules'], 1)] or '(none)',
    }


def _pin_diff(info: dict) -> dict:
    return {
        'PIN / password': 'set' if info['set'] else '(not set)',
        'login mode': info['login'],
        'session duration': f'{info["ttl"]}s',
        **({'prompt note': info['label']} if info['label'] else {}),
    }


def current(conn: sqlite3.Connection, obj: str) -> dict | None:
    from . import edgeexits
    what, _, name = obj.partition(':')
    if what == 'policy':
        try:
            parse_scope(conn, name)
        except PolicyError:
            return None
        rules = rules_of(conn, name)
        return {
            'scope': scope_label(name),
            'rules': [f'{i}. {edgeexits.rule_text(r)}' for i, r in enumerate(rules, 1)] or '(none)',
            'effect': layer_summary(rules, name),
        }
    if what == 'defaults' and name == 'resources':
        return _defaults_diff(conn, resource_defaults(conn))
    if what == 'nodeperm':
        kind, sep, node = name.partition(':')
        if not sep or kind not in ('exit', 'site'):
            return None
        try:
            parse_scope(conn, f'{kind}:{node}')
        except PolicyError:
            return None
        return _perm_diff(node_permissions(conn, node, kind))
    if what == 'pin':
        info = pin_info(conn, name)
        return _pin_diff(info) if info else None
    return None


def _change(conn: sqlite3.Connection, obj: str, after: dict | None) -> dict:
    return {'object': obj, 'before': current(conn, obj), 'after': after}


def plan(conn: sqlite3.Connection, kind: str, p: dict) -> tuple[dict, list[dict], str]:
    from . import edgeexits, edgesites, resourceexits
    if kind == 'pin-set':
        name = str(p.get('resource') or '').strip()
        if not RESOURCE_NAME.fullmatch(name):
            raise PolicyError('invalid resource name')
        info = pin_info(conn, name)
        if not info:
            raise PolicyError(f'no resource {name}', 404)
        if info['protocol'] not in cn.HTTP_PROTOCOLS:
            raise PolicyError('only an HTTP or HTTPS resource can use PIN / password authentication')
        clear = bool(p.get('clear'))
        ttl = exitpin.check_ttl(p.get('ttl') if p.get('ttl') is not None else info['ttl'])
        label = exitpin.check_label(p.get('label') if 'label' in p else info['label'])
        if clear:
            if not info['set'] and info['login'] != 'pin':
                raise PolicyError('that changes nothing')
            new_login = 'none' if info['login'] == 'pin' else info['login']
            after = _pin_diff({'set': False, 'login': new_login, 'ttl': ttl, 'label': ''})
            after['access without it'] = cn.access_summary(edgeexits.rules_of(conn, name), new_login)
            return ({'resource': name, 'clear': True, 'login': new_login},
                    [_change(conn, f'pin:{name}', after)],
                    f'clear PIN / password authentication on {name}')
        secret = p.get('pin')
        enable = p.get('enable', True)
        if not isinstance(enable, bool):
            raise PolicyError('enable must be true or false')
        if secret is not None and secret != '':
            try:
                hashed = exitpin.hash_pin(secret)
            except exitpin.PinError as exc:
                raise PolicyError(str(exc)) from None
            ver = exitpin.pin_version(hashed)
            rotated = True
        elif info['set']:
            hashed, ver, rotated = info['hash'], info['version'], False
        else:
            raise PolicyError('enter a PIN or password (4 to 128 characters)')
        new_login = 'pin' if enable else ('none' if info['login'] == 'pin' else info['login'])
        after = _pin_diff({'set': True, 'login': new_login, 'ttl': ttl, 'label': label})
        if rotated:
            after['PIN / password'] = 'set (rotated: existing sessions will be signed out)' if info['set'] else 'set (new)'
        if not rotated and after == current(conn, f'pin:{name}'):
            raise PolicyError('that changes nothing')
        # Never store plaintext PIN in params_json: only the scrypt hash and version token.
        kept = {'resource': name, 'clear': False, 'pin_hash': hashed, 'pin_version': ver, 'ttl': ttl, 'label': label, 'login': new_login}
        return kept, [_change(conn, f'pin:{name}', after)], (f'set PIN / password on {name}' if rotated else f'update PIN settings on {name}')

    if kind == 'policy-rules-set':
        scope = str(p.get('scope') or '').strip()
        parse_scope(conn, scope)
        rules = check_rules(conn, p.get('rules'), layer=scope != DEFAULTS_SCOPE)
        if rules == rules_of(conn, scope):
            raise PolicyError('that changes nothing')
        after = {
            'scope': scope_label(scope),
            'rules': [f'{i}. {edgeexits.rule_text(r)}' for i, r in enumerate(rules, 1)] or '(none)',
            'effect': layer_summary(rules, scope),
        }
        return {'scope': scope, 'rules': rules}, [_change(conn, f'policy:{scope}', after)], f'update {scope_label(scope)} ({len(rules)} rule(s))'

    if kind == 'resource-defaults-set':
        rec = check_resource_defaults(conn, p)
        before = current(conn, 'defaults:resources')
        after = _defaults_diff(conn, rec)
        if after == before:
            raise PolicyError('that changes nothing')
        return rec, [_change(conn, 'defaults:resources', after)], 'update resource defaults'

    if kind == 'node-permissions-set':
        rec = check_node_permissions(conn, p)
        obj = f'nodeperm:{rec["kind"]}:{rec["node"]}'
        before = current(conn, obj)
        after = _perm_diff(rec)
        if after == before:
            raise PolicyError('that changes nothing')
        # Warn clearly in the diff if currently assigned resources or sites will be blocked.
        affected: list[str] = []
        if rec['mode'] == 'allowlist':
            if rec['kind'] == 'exit':
                for rname in resourceexits.resources_on(conn, rec['node']):
                    if rec['allowed_resources'] and rname not in rec['allowed_resources']:
                        affected.append(f'resource {rname} will be blocked on {rec["node"]}')
                    elif not rec['allowed_resources'] and not rec['allowed_sites']:
                        affected.append(f'resource {rname} will be blocked on {rec["node"]}')
                    else:
                        for t in edgesites.targets(conn, resource=rname):
                            if rec['allowed_sites'] and t['site'] not in rec['allowed_sites']:
                                affected.append(f'{rname} target on site {t["site"]} will be dropped on {rec["node"]}')
            else:
                for t in edgesites.targets(conn, site=rec['node']):
                    if (not rec['allowed_exits'] and not rec['allowed_resources']) or \
                       (rec['allowed_resources'] and t['resource'] not in rec['allowed_resources']):
                        affected.append(f'resource {t["resource"]} will be blocked on site {rec["node"]}')
                    for ex in t['exits']:
                        if rec['allowed_exits'] and ex not in rec['allowed_exits']:
                            affected.append(f'exit {ex} will be blocked from reaching {t["resource"]} on site {rec["node"]}')
        if affected:
            after['impact'] = sorted(set(affected))
        label = 'entrance / exit node' if rec['kind'] == 'exit' else 'site node'
        return rec, [_change(conn, obj, after)], f'set routing permissions for {label} {rec["node"]} ({rec["mode"]})'

    raise PolicyError(f'unknown policy plan kind {kind}')


def apply(ctl, conn: sqlite3.Connection, plan_row: dict, actor: str, now: int) -> dict:
    kind, p = plan_row['kind'], plan_row['params']
    if kind == 'pin-set':
        if p.get('clear'):
            conn.execute("UPDATE edge_resources SET pin_hash = NULL, pin_version = NULL, pin_label = '', login = ?, updated_at = ?, updated_by = ? WHERE name = ?",
                         (p['login'], now, actor, p['resource']))
        else:
            conn.execute('UPDATE edge_resources SET pin_hash = ?, pin_version = ?, pin_ttl = ?, pin_label = ?, login = ?, updated_at = ?, updated_by = ? WHERE name = ?',
                         (p['pin_hash'], p['pin_version'], p['ttl'], p['label'], p['login'], now, actor, p['resource']))
        ctl.audit(conn, actor, 'pin-set', 'ok', p['resource'],
                  {'cleared': bool(p.get('clear')), 'login': p['login'], 'plan': plan_row['id']})
        return {}
    if kind == 'policy-rules-set':
        set_rules(conn, p['scope'], p['rules'])
        ctl.audit(conn, actor, 'policy-rules-set', 'ok', p['scope'], {'rules': len(p['rules']), 'plan': plan_row['id']})
        return {}
    if kind == 'resource-defaults-set':
        saved = {k: p[k] for k in DEFAULT_SETTINGS}
        store.set_setting(conn, DEFAULTS_KEY, json.dumps(saved, sort_keys=True))
        set_rules(conn, DEFAULTS_SCOPE, p.get('rules') or [])
        ctl.audit(conn, actor, 'resource-defaults-set', 'ok', 'defaults:resources',
                  {'waf_mode': saved['waf_mode'], 'login': saved['login'], 'profile': saved['profile'], 'rules': len(p.get('rules') or []), 'plan': plan_row['id']})
        return {}
    if kind == 'node-permissions-set':
        set_node_permissions(conn, p, actor, now)
        ctl.audit(conn, actor, 'node-permissions-set', 'ok', f'{p["kind"]}:{p["node"]}',
                  {'mode': p['mode'], 'allowed_sites': p['allowed_sites'], 'allowed_resources': p['allowed_resources'],
                   'allowed_exits': p['allowed_exits'], 'plan': plan_row['id']})
        return {}
    raise PolicyError(f'unknown policy plan kind {kind}')


def overview(conn: sqlite3.Connection) -> dict:
    """Full policy, defaults, and node permissions view for GET /api/policy."""
    from . import edgeexits
    master = rules_of(conn, MASTER_SCOPE)
    defs = resource_defaults(conn)
    exit_names = [r[0] for r in conn.execute("SELECT name FROM edge_nodes WHERE kind = 'exit' ORDER BY name").fetchall()]
    site_names = sorted({r[0] for r in conn.execute("SELECT name FROM edge_sites WHERE state != 'retired'").fetchall()} |
                        {r[0] for r in conn.execute("SELECT name FROM edge_nodes WHERE kind = 'site'").fetchall()})
    resources = [r[0] for r in conn.execute('SELECT name FROM edge_resources ORDER BY name').fetchall()]
    exits = {}
    for name in exit_names:
        rs = rules_of(conn, exit_scope(name))
        exits[name] = {
            'rules': rs,
            'text': [edgeexits.rule_text(r) for r in rs],
            'summary': layer_summary(rs, exit_scope(name)),
            'permissions': node_permissions(conn, name, 'exit'),
        }
    sites = {}
    for name in site_names:
        rs = rules_of(conn, site_scope(name))
        sites[name] = {
            'rules': rs,
            'text': [edgeexits.rule_text(r) for r in rs],
            'summary': layer_summary(rs, site_scope(name)),
            'permissions': node_permissions(conn, name, 'site'),
        }
    return {
        'master': {'rules': master, 'text': [edgeexits.rule_text(r) for r in master], 'summary': layer_summary(master, MASTER_SCOPE)},
        'defaults': {
            'settings': {k: defs[k] for k in DEFAULT_SETTINGS},
            'rules': defs['rules'],
            'text': [edgeexits.rule_text(r) for r in defs['rules']],
            'summary': layer_summary(defs['rules'], DEFAULTS_SCOPE),
        },
        'exits': exits,
        'sites': sites,
        'exit_names': exit_names,
        'site_names': site_names,
        'resources': resources,
        'lists': sorted(edgeexits.lists_of(conn)),
    }
