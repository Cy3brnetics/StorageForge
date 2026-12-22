"""Every change the web page makes is a plan first: made, reviewed as a diff, then applied only once the person confirms it is them
again with a fresh second factor through Authelia (the spec's "plan, review, re-confirm, audit"; authelia.Elevation). Each step is in
the audit chain, keyed by the Authelia username: plan-new, plan-discard, plan-apply (ok with the re-confirm method, denied when the
second factor was not taken, refused when the plan is stale or out of date) and the change itself.

    kind              what it changes                                   who may plan and apply it
    token-new         a one-time enrolment token for a node              operator, admin
    node-remove       a node, its bundles and its unused tokens           operator, admin
    resource-add      a resource: domain, protocol, optional web profile, WAF block    operator, admin
    resource-change   a resource's WAF mode (detect for up to 14 days), login, whether its targets are told who signed in, and
                      its protocol: http and https one for the other, tcp and udp one for the other, its exits, targets and
                      rules kept (between the two kinds: remove it and add it again)
    resource-remove   a resource and its targets
    brand-change      the display name, logo and favicon (white-label)      admin
    exit-endpoint     the public address and port sites call an exit at    operator, admin
    net-renew         new preshared keys for every pair on the edge network, or every pair of one node
    site-add          a site and its target allow list; a one-time token for its connector, shown once
    site-allow        a site's target allow list (what is a target of a resource stays on it)
    site-retire       a site: its targets, its connector's node and its place on the edge network; refused while a resource
                      has its only targets there
    target-add        a target of a resource on a site, from the site's allow list
    service-publish   a subdomain and where its service runs, as one plan: the resource, its exits, its target (allowed on its site),
                      who gets in and, when an exit has none yet, its sign-in portal (easypublish.py); the portal needs settings too
    service-target    a resource's one target moved to another address, the same way
    target-remove     a target
    resource-exit     the exits a resource is served from, in order, each active, standby or drain (resourceexits.py); and whether
                      its DNS records are pinned (left as they are by health and plans alike). exit and standby, as before, are
                      the first two: the exit active, the standby standby only
    exit-drain        an exit taken out of DNS for every resource it serves (role drain, each role kept), or given them back
    failover-set      how health moves the records that follow the exits: their TTL, when an exit is down and up again, how
                      often the exits probe each other (exithealth.py)      admin
    rules-set         a resource's access rules, whole, in the order they are tried; no rule matching is deny
    list-set          a named rule list (addresses, networks, ranges, country:XX, asn:N), made or changed: every resource whose
                      rules name it changes with it
    list-remove       a rule list no rule names
    acme-set          the ACME account email and directory the exits get their certificates with      admin
    ban-set           the operator's bans, whole: addresses and networks every exit drops before anything else
    never-ban-set     addresses and networks CrowdSec's decisions never ban on an exit (and no ban may touch)   admin
    alerts-set        the alerts' thresholds, webhook and email (monitor.py); the secrets are set on the host   admin
    login-set         an exit's sign-in portal: the domain its Authelia's portal is served on (edgelogin.py), or none   admin
    admin-page-set    the controller's own page as a private resource (edge-admin.edge.internal on the exits' client address),
                      for the remote devices of its admins, operators and viewers, turned on or off      admin
    deploy-kit        the wizard without a main controller (standalone.py): exits and sites, each given its compose file with a
                      one-time token, and a Proxmox VE host's nftables lines, shown once when applied

    dns-client-set    an exit's encrypted DNS for remote devices (DNS over HTTPS and over TLS, devicedns.py): on, published on its
                      public address (a device token always needed there), its name, who reaches it, logging, upstream   admin
    dns-client-token  a device's DNS token, made anew and shown once with its setup; only its SHA-256 is kept
    dns-site-set      a site's encrypted DNS for its own LAN (sitedns.py): on, the LAN address it is published on, its LAN ranges,
                      DoT and DoH, upstream, outside sources with a token, its name and certificate   admin
    dns-site-client   a token for an outside client of a site's DNS, made and shown once, or revoked; only its SHA-256 is kept

    worker-set, worker-remove, worker-attach, worker-detach
                      a worker (code that runs on the exits, in front of a resource's targets), its versions, and which HTTP
                      resource runs it, failing open or closed (edgeworkers.py); the review of worker-set shows the code's diff   admin

    ring-policy       the relay paths (edgepath.py): the probes' policy, whether exits relay, each node's relay, failure domain
                      and (a site) the endpoint it relays at; and the relays' ports staged for every pair a relay could carry, as
                      the diff shows them. Which staged relay a pair uses is then data in the signed paths   admin

    domain-add, domain-change, domain-remove, records-set, zone-import, dns-sync, dnskey-add, dnskey-revoke
                      a domain, its records, its drift and the DNS API's scoped keys (edgedns.py); after each, the managed
                      records are written again and every hosted domain pushed (edgedns.settle)

People are not planned here: they are Authelia's (its users file; `storageforge-edge authelia user add` on the host).

A plan holds what was asked (params) and the diff (changes: [{object, before, after}]), never a token: a token is made when the plan
is applied and shown once in that answer. A plan is applied against the state it was made from: if any
object's "before" is no longer what it was, the plan is stale and refused, and a new one has to be made. A plan is good for
24 hours.

**Deny by default** (owner's answer 5): a new resource has no allow rule, so it serves nobody until one is added, and the diff says so
in those words. Its WAF starts in block (the owner's default for open question 1); detect is something a person turns on for at
most 14 days. TCP and UDP resources have no WAF: they are marked so. Every plan that changes what an exit serves (a resource, its
rules, a list, its targets, its exit, the ACME settings, the display name its error pages show) is followed by a publish, and the
exit gets its next bundle (edgeexits.py).

A resource's protocol is what its exit speaks to its targets: https when a target serves TLS itself, http when it serves plain
HTTP. Visitors reach an HTTP resource over HTTPS with the exit's certificate either way.

A plan that changes who peers with whom on the edge network, or with which keys (PUBLISHES), is followed by a publish
(publish.py): the nodes it touches get their next bundle in the same answer.

Remote devices (edgedevices.py): device-add adds a phone or laptop for a person, by the public key it made or, with make, a key
made here that the answer shows once in its .conf and QR code and that nothing keeps; device-revoke takes it out. Both publish,
so the exit has the device, or no longer has it, at the bundle made in the same answer. A resource's audience says who reaches
it: public (the internet, as before), private (remote devices only, as <name>.edge.internal) or both.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time

import base64

from storageforge_index import accessrules

from . import (brand, compile_nginx, compile_workers, devicedns, easypublish, edgedevices, edgedns, edgeexits, edgelogin, edgenet, edgepath, edgepolicy, edgesites,
               edgevisitors, edgeworkers, exithealth, exitpin, monitor, resourceexits, sitedns, store, tokens)

KINDS = ('token-new', 'node-remove', 'resource-add', 'resource-change', 'resource-remove', 'brand-change', 'exit-endpoint', 'net-renew',
         'site-add', 'site-allow', 'site-retire', 'target-add', 'target-remove', 'resource-exit', 'rules-set', 'list-set', 'list-remove',
         'acme-set', 'ban-set', 'never-ban-set', 'alerts-set', 'login-set', 'device-add', 'device-revoke', 'deploy-kit',
         'admin-page-set', 'exit-drain', 'failover-set', *edgedns.KINDS, *edgeworkers.KINDS, *devicedns.KINDS, *sitedns.KINDS,
         *edgepath.KINDS, *edgepolicy.KINDS, *easypublish.KINDS)
PUBLISHES = ('domain-add', 'domain-change', 'domain-remove', 'records-set', 'zone-import', 'dns-sync', 'admin-page-set', 'token-new', 'site-add', 'deploy-kit', 'device-add', 'device-revoke', 'node-remove', 'resource-change', 'resource-remove', 'exit-endpoint', 'net-renew', 'site-retire', 'target-add', 'target-remove',
             'resource-exit', 'rules-set', 'list-set', 'list-remove', 'acme-set', 'brand-change', 'ban-set', 'never-ban-set', 'login-set',
             'exit-drain', 'failover-set', *edgeworkers.PUBLISHES, *devicedns.PUBLISHES, *sitedns.PUBLISHES, *edgepath.PUBLISHES, *edgepolicy.PUBLISHES,
             *easypublish.KINDS)
PERMISSION = {k: ('settings' if k in ('brand-change', 'acme-set', 'never-ban-set', 'alerts-set', 'login-set', 'admin-page-set', 'failover-set') else 'change')
              for k in KINDS} | edgedns.PERMISSION | edgeworkers.PERMISSION | devicedns.PERMISSION | sitedns.PERMISSION | edgepath.PERMISSION | edgepolicy.PERMISSION | easypublish.PERMISSION
GOOD_FOR = 24 * 3600
# plans after which each resource's records' exits are worked out again (exithealth.follow), as part of the plan
FOLLOWS = ('resource-add', 'resource-remove', 'resource-exit', 'exit-drain', 'node-remove', 'exit-endpoint', 'failover-set', *easypublish.KINDS)
PROTOCOLS = ('http', 'https', 'tcp', 'udp')
WAF_MODES = ('block', 'detect')
AUDIENCES = compile_nginx.AUDIENCES
LOGINS = ('none', 'authelia', 'pin')
MAX_DETECT_DAYS = 14
RESOURCE_NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]')
NOBODY = 'deny by default: no rule allows anyone yet, so it serves nobody'
BALANCES = compile_nginx.BALANCES


class PlanError(ValueError):
    """A plan that cannot be made or applied, with a status for the API."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── the state an object is in, as a plan shows it ──────────────────
# what a change refuses with when it is applied, besides a PlanError
APPLY_ERRORS = (brand.BrandError, tokens.TokenError, edgenet.NetError, edgesites.SiteError, edgeexits.ExitConfError, edgedevices.DeviceError,
                edgedns.DnsError, edgeworkers.WorkerPlanError, compile_workers.WorkerError, devicedns.DnsClientError, sitedns.SiteDnsError,
                edgepolicy.PolicyError, exitpin.PinError, sqlite3.IntegrityError)


def current(conn: sqlite3.Connection, obj: str) -> dict | None:
    what, _, name = obj.partition(':')
    if what in ('domain', 'record', 'dnskey', 'drift', 'checks'):
        return edgedns.current(conn, obj)
    if what in ('worker', 'worker-on'):
        return edgeworkers.current(conn, obj)
    if what in ('device-dns', 'dns-token'):
        return devicedns.current(conn, obj)
    if what in ('site-dns', 'site-dns-client'):
        return sitedns.current(conn, obj)
    if what == 'ring':
        return edgepath.current(conn, obj)
    if what in ('policy', 'defaults', 'nodeperm', 'pin'):
        return edgepolicy.current(conn, obj)
    if what == 'node':
        row = conn.execute('SELECT kind, enrolled_at FROM edge_nodes WHERE name = ?', (name,)).fetchone()
        return {'kind': row[0], 'enrolled': time.strftime('%Y-%m-%d %H:%M', time.gmtime(row[1])) + ' UTC'} if row else None
    if what == 'resource':
        row = conn.execute('SELECT domain, protocol, waf_mode, detect_until, login, state, balance, rate_limit, paranoia, exclusions_json, '
                           'public_port, forward_identity, audience FROM edge_resources WHERE name = ?', (name,)).fetchone()
        if not row:
            return None
        http = row[1] in ('http', 'https')
        out = {'domain': row[0], 'protocol': row[1], 'waf': row[2] if http else 'none (not HTTP)',
               'login': row[4], 'state': row[5], 'access': compile_nginx.access_summary(edgeexits.rules_of(conn, name), row[4]),
               'balance': row[6] or 'round_robin'}
        if (row[12] or 'public') != 'public':
            out['audience'] = _audience_text(row[12], name)
        if http:
            out['rate limit'] = row[7] or compile_nginx.DEFAULT_RATE
            out['paranoia'] = row[8]
            if json.loads(row[9] or '[]'):
                out['WAF exclusions'] = json.loads(row[9])
        else:
            out['port'] = row[10]
        if row[2] == 'detect' and row[3]:
            out['detect until'] = time.strftime('%Y-%m-%d', time.gmtime(row[3]))
        for n in edgedns.private_names(conn, name):
            out['internal name'] = f'{n} (remote devices, and the internal domain\'s DNS)'
        if http and row[11]:
            out['identity to targets'] = 'Remote-User, Remote-Groups, Remote-Name and Remote-Email, from the sign-in'
        return out
    if what == 'rules':
        row = conn.execute('SELECT login FROM edge_resources WHERE name = ?', (name,)).fetchone()
        if not row:
            return None
        rules = edgeexits.rules_of(conn, name)
        return {'rules': [f'{i}. {edgeexits.rule_text(r)}' for i, r in enumerate(rules, 1)] or '(none)',
                'then': 'deny', 'access': compile_nginx.access_summary(rules, row[0])}
    if what == 'list':
        rec = edgeexits.lists_full(conn).get(name)
        return {'entries': rec['entries'] or '(empty)', 'comment': rec['comment'] or '', 'used by': edgeexits.used_by(conn, name) or '(nothing)'} if rec else None
    if what == 'settings' and name == 'acme':
        a = edgeexits.acme(conn)
        return {'account email': a.get('email') or '(none: the authority sends no expiry warnings)',
                'directory': a.get('directory') or edgeexits_default_directory()}
    if what == 'exit':
        network = edgenet.load(conn)
        m = edgenet.member(network, name) if network else None
        if m is None or m['state'] != 'active' or m.get('kind') != 'exit':
            return None
        out = {'address on the edge network': m['address'],
               'endpoint': edgenet.sfnet.format_endpoint(m['endpoint'], m.get('endpoint_port') or network['port']) if m.get('endpoint') else '(none: sites cannot call it)'}
        if m.get('ctl_endpoint'):
            out['the controller calls it at'] = edgenet.ctl_endpoint_of(network, m)
        return out
    if what == 'site':
        st = edgesites.get(conn, name)
        if st is None:
            return None
        if st['state'] == 'retired':
            return {'state': 'retired'}
        enrolled = conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'site'", (name,)).fetchone()
        return {'host': st['host'] or '(not named)', 'allows': st['allowed'] or '(nothing yet)',
                'connector': 'enrolled' if enrolled else 'not enrolled yet', 'targets': len(edgesites.targets(conn, name))}
    if what == 'target':
        resource, _, rest = name.partition('/')
        site, _, where = rest.partition('/')
        rows = [t for t in edgesites.targets(conn, site, resource) if edgesites.target_text(t['address'], t['port'], t['proto']) == where]
        if not rows:
            return None
        t = rows[0]
        return {'listens on': f'port {t["listen_port"]} of the site\'s edge network address', 'exits that may reach it': t['exits'] or '(none yet)',
                'weight': t['weight'], 'backup': 'yes: only when every other target is down' if t['backup'] else 'no'}
    if what == 'route':
        row = conn.execute('SELECT dns_pinned FROM edge_resources WHERE name = ?', (name,)).fetchone()
        if not row:
            return None
        return {'exits': resourceexits.text(resourceexits.exits_of(conn, name)), 'DNS records': _pin_text(bool(row[0]))}
    if what == 'drain':
        if not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (name,)).fetchone():
            return None
        return {'drained': 'yes: out of DNS for every resource it serves, still configured' if resourceexits.drained(conn, name) else 'no',
                'roles': [f'{r}: {resourceexits.role_on(conn, r, name)}' for r in resourceexits.resources_on(conn, name)] or '(it serves nothing)'}
    if what == 'settings' and name == 'failover':
        return exithealth.text(exithealth.settings(conn))
    if what == 'net' and name == 'keys':
        st = edgenet.psk_state(conn)
        return {'pairs with a preshared key': len(st['pairs']), 'generations': sorted({int(r['gen']) for r in st['pairs'].values()}),
                'asked to renew': len(st['renew'])}
    if what == 'settings' and name in ('bans', 'never_ban'):
        key = edgeexits.BANS_KEY if name == 'bans' else edgeexits.NEVER_KEY
        return {'entries': [f'{b["address"]}' + (f' ({b["comment"]})' if b['comment'] else '') for b in edgeexits.bans(conn, key)] or '(none)'}
    if what == 'portal':
        if not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (name,)).fetchone():
            return None
        p = edgelogin.portal_of(conn, name)
        return {'sign-in portal': p['portal'] if p else '(none: rules that need a sign-in refuse)',
                **({'session cookie for': p['cookie_domain'], 'DNS record': _portal_dns(conn, name, p['portal'])} if p else {})}
    if what == 'settings' and name == 'alerts':
        n = monitor.notify_settings(conn)
        e = n['email']
        return {'thresholds': monitor.thresholds(conn), 'webhook': n['webhook'] or '(none)',
                'email': f'to {e["to"]} from {e["from"]} via {e["host"]}:{e["port"]}' + (f' as {e["user"]}' if e['user'] else '') if e['to'] else '(none)'}
    if what == 'settings' and name == 'brand':
        b = brand.get(conn)
        return {'display name': b['display_name'] or '(none: no name is shown)', 'logo': brand.fingerprint_of(b['logo']),
                'favicon': brand.fingerprint_of(b['favicon'])}
    if what == 'device':
        return edgedevices.current(conn, name)
    if what == 'settings' and name == 'admin_page':
        if not edgedevices.admin_on(conn):
            return {'the page as a private resource': 'off: reached on the address it is published on only'}
        return {'the page as a private resource': f'on, as {edgedevices.private_name(edgedevices.ADMIN)}:{edgedevices.ADMIN_PORT} on each exit\'s '
                                                  'client address',
                'reached by': 'the remote devices of people with an admin, operator or viewer role, through the sign-in service'}
    if what == 'net' and name == 'edge':
        network = edgenet.load(conn)
        return {'range': network['range'], 'port': network['port']} if network else None
    raise PlanError(f'no such kind of object: {what}')


def _pin_text(pinned: bool) -> str:
    return ('pinned: left as they are, by health and by plans' if pinned
            else 'follow the exits: every healthy active exit, else the healthy standbys, never empty')


def _audience_text(audience: str, name: str) -> str:
    return {'private': f'private: remote devices only, as {edgedevices.private_name(name)}; never on the internet',
            'both': f'both: the internet, and remote devices as {edgedevices.private_name(name)}'}.get(audience, 'public')


def edgeexits_default_directory() -> str:
    from . import exit as exit_
    return exit_.LETSENCRYPT + ' (the default)'


def _way_in(conn, kind: str, p: dict) -> dict:
    """How a token's node reaches the controller (bootstrap.py): {'kept': the plan's params, 'shown': for its diff}. Over the edge
    network once the controller's link has enrolled: an exit needs the address the controller calls it at, a site the exit it joins
    through (the first enrolled one when not named)."""
    from . import bootstrap
    kept, shown = {}, {}
    endpoint, ctl_ep, via = (str(p.get(k) or '').strip() or None for k in ('endpoint', 'controller_endpoint', 'via'))
    try:
        for v in (endpoint, ctl_ep):
            if v:
                edgenet.parse_endpoint(v)
    except edgenet.NetError as exc:
        raise PlanError(str(exc)) from None
    if via and not tokens.NAME.fullmatch(via):
        raise PlanError('via is an exit\'s name')
    network = bootstrap.ready(conn)
    if kind == 'exit':
        kept = {k: v for k, v in (('endpoint', endpoint), ('controller_endpoint', ctl_ep)) if v}
        if network is not None and not endpoint:
            raise PlanError('the controller calls a new exit at its public address: give endpoint (address, or address:port)')
    elif kind == 'site' and via:
        kept = {'via': via}
    if network is None:
        shown['enrols'] = 'at the controller\'s URL (the controller is not on the edge network yet: its link has not joined)'
    elif kind == 'exit':
        shown['enrols'] = f'over the edge network: the controller calls it at {ctl_ep or endpoint} and it enrols through that tunnel'
    else:
        try:
            via = bootstrap.pick_via(network, via)
        except bootstrap.BootstrapError as exc:
            raise PlanError(str(exc)) from None
        shown['enrols'] = f'over the edge network, through exit {via}'
    return {'kept': kept, 'shown': shown}


def _internal_zone(conn, zone, audience: str) -> str:
    """An internal domain a private resource takes a name in, beside <name>.edge.internal."""
    d = edgedns.domain(conn, str(zone).lower().rstrip('.'))
    if not d or d['kind'] != 'internal':
        raise PlanError(f'{str(zone)[:80]} is not an internal domain here (Domains)')
    if audience not in ('private', 'both'):
        raise PlanError('a name in an internal domain is for a resource remote devices reach (audience private or both)')
    return d['name']


def _not_devices_dns(conn, fqdn: str) -> None:
    """A resource's name at dns.<zone> or under it, while an exit's devices' DNS answers that name itself, would never be reached."""
    e = devicedns.holder(conn, fqdn)
    if e:
        raise PlanError(f'{fqdn} is the remote devices\' DNS name on exit {e} (dns-client-set): give the resource another name')


def _stream_port(conn, protocol: str, port, audience: str, name: str | None = None) -> int:
    """A TCP or UDP resource's port on its exits, checked for that protocol (name: the resource itself, whose port it is already)."""
    if type(port) is not int or not 1 <= port <= 65535 or port in (80, 443):
        raise PlanError('a TCP or UDP resource has a port of its own on its exit, 1 to 65535 but not 53, 80 or 443'
                        if audience == 'private' else 'a TCP or UDP resource has a public port of its own, 1 to 65535 but not 80 or 443')
    if port == 53 and audience != 'public':
        raise PlanError('port 53 on the exit\'s client address is the remote devices\' DNS')
    if port == edgedevices.ADMIN_PORT and audience != 'public' and protocol == 'tcp':
        raise PlanError(f'tcp {port} on the exit\'s client address is the controller\'s own page ({edgedevices.private_name(edgedevices.ADMIN)})')
    if port == compile_nginx.DNS_DOT_PORT and protocol == 'tcp':
        raise PlanError(f'tcp {port} is the remote devices\' DNS over TLS on the exits (dns-client-set): pick another port')
    if port in compile_nginx.RESERVED_PORTS or compile_nginx.RELAY_PORTS[0] <= port <= compile_nginx.RELAY_PORTS[1]:
        raise PlanError(f'{port} is the exits\' own, between each other (certificate tokens {compile_nginx.PEER_ACME_PORT}, and '
                        f'{compile_nginx.RELAY_PORTS[0]} to {compile_nginx.RELAY_PORTS[1]} for what they pass on): pick another port')
    lo, hi = edgepath.ringpath.RELAY_PORTS['sfedge']
    if protocol == 'udp' and lo <= port <= hi:
        raise PlanError(f'udp {lo} to {hi} are the edge network\'s relay ports on the exits (ring-policy): pick another port')
    if conn.execute('SELECT name FROM edge_resources WHERE public_port = ? AND protocol = ? AND name IS NOT ?', (port, protocol, name)).fetchone():
        raise PlanError(f'{protocol} port {port} is another resource\'s')
    return port


def _protocol_class(protocol: str) -> str:
    return 'HTTP' if protocol in ('http', 'https') else 'stream'


def _stream_switch(conn, name: str, protocol: str, audience: str | None = None) -> None:
    """Between tcp and udp a resource's port is the other protocol's, its targets are reached over it and its rules are of its kind:
    the port has to be free and allowed for it, each target on its site's allow list as that, and every rule has to hold for it.
    Checked when the plan is made and again when it is applied; raises SiteError or ExitConfError, as apply catches."""
    port, was = conn.execute('SELECT public_port, audience FROM edge_resources WHERE name = ?', (name,)).fetchone()
    try:
        _stream_port(conn, protocol, port, audience or was or 'public', name)
    except PlanError as exc:
        raise edgeexits.ExitConfError(str(exc)) from None
    for t in edgesites.targets(conn, resource=name):
        want = edgesites.target_text(t['address'], t['port'], protocol)
        if want not in ((edgesites.get(conn, t['site']) or {}).get('allowed') or []):
            raise edgesites.SiteError(f'its target {want} is not on {t["site"]}\'s allow list: add it there (site-allow), or remove the '
                                      'target, first')
    try:
        accessrules.validate_rules(edgeexits.rules_of(conn, name), accessrules.kind_of(f'edge:{name}', protocol), edgeexits.lists_of(conn))
    except accessrules.AccessError as exc:
        raise edgeexits.ExitConfError(f'its rules do not hold for {protocol}: {exc}') from None


def _portal_dns(conn, exit_: str, portal: str) -> str:
    """The record an exit's sign-in portal gets (edgedns.portal_record), as login-set's diff shows it."""
    return edgedns.portal_text(edgedns.portal_record(conn, edgenet.load(conn), exit_, portal))


def _change(conn, obj: str, after) -> dict:
    return {'object': obj, 'before': current(conn, obj), 'after': after}


def _need(value, what: str, rx: re.Pattern) -> str:
    if not isinstance(value, str) or not rx.fullmatch(value):
        raise PlanError(f'{what} is not valid')
    return value


# ── making a plan ───────────────────────────────────────────────────
def _plan(conn, kind: str, p: dict, now: int) -> tuple[dict, list[dict], str]:
    """(params kept, changes, summary) for a kind, after checking what was asked against what is there."""
    if kind == 'token-new':
        name, nkind = p.get('name'), p.get('kind')
        try:
            tokens.check_name(name, nkind)
        except tokens.TokenError as exc:
            raise PlanError(str(exc)) from None
        if nkind not in tokens.NODE_KINDS:
            raise PlanError('a token is for an exit or a site: the controller\'s own link has its token from the controller itself')
        way = _way_in(conn, nkind, p)
        replace = bool(p.get('replace'))
        before = current(conn, f'node:{name}')
        if before and not replace:
            raise PlanError(f'{name} is enrolled already: a token for it re-enrols it only with replace')
        if before and before['kind'] != nkind:
            raise PlanError(f'{name} is enrolled as {before["kind"]}, not {nkind}')
        after = {'kind': nkind, 'enrolment token': f'one new, shown once when this plan is applied, good for {tokens.HOURS} hours',
                 **way['shown']}
        if before:
            after['enrolled'] = before['enrolled'] + ' (its keys are pinned anew when it joins with the token)'
        return ({'name': name, 'kind': nkind, 'replace': replace, **way['kept']}, [_change(conn, f'node:{name}', after)],
                f'{"re-enrol" if before else "enrol"} {nkind} {name}: a one-time token')
    if kind == 'node-remove':
        name = _need(p.get('name'), 'the node name', tokens.NAME)
        if not current(conn, f'node:{name}'):
            raise PlanError(f'no node {name} is enrolled', 404)
        return {'name': name}, [_change(conn, f'node:{name}', None)], f'remove node {name}: its pinned keys and its bundles'
    if kind == 'resource-add':
        name = _need(p.get('name'), 'the resource name (lower-case letters, digits and -)', RESOURCE_NAME)
        if name == edgedevices.ADMIN:
            raise PlanError(f'{name} is the controller\'s own page (admin-page-set): give the resource another name')
        if name == devicedns.LABEL and devicedns.holds_label(conn):
            raise PlanError(f'{name} is the remote devices\' DNS name ({name}.{edgedevices.SUFFIX}, dns-client-set): give the resource another name')
        audience = p.get('audience') or 'public'
        if audience not in AUDIENCES:
            raise PlanError(f'the audience is one of {", ".join(AUDIENCES)}')
        if audience == 'private':
            if p.get('domain') and str(p['domain']).lower().rstrip('.') != edgedevices.private_name(name):
                raise PlanError(f'a private resource has no public domain: remote devices reach it as {edgedevices.private_name(name)}')
            domain = edgedevices.private_name(name)
        else:
            domain = _need(str(p.get('domain') or '').lower().rstrip('.'), 'the domain', DOMAIN)
            if domain == edgedevices.SUFFIX or domain.endswith('.' + edgedevices.SUFFIX):
                raise PlanError(f'{edgedevices.SUFFIX} is the remote devices\' own name space: a public resource has a domain of yours')
        protocol = p.get('protocol') or 'https'
        if protocol not in PROTOCOLS:
            raise PlanError(f'the protocol is one of {", ".join(PROTOCOLS)}')
        if current(conn, f'resource:{name}'):
            raise PlanError(f'there is a resource {name} already')
        if conn.execute('SELECT name FROM edge_resources WHERE domain = ?', (domain,)).fetchone():
            raise PlanError(f'{domain} is another resource\'s domain')
        http = protocol in ('http', 'https')
        defs = edgepolicy.resource_defaults(conn)
        def_waf = defs['waf_mode'] if http else 'none'
        def_bal = defs['balance']
        def_login = defs['login'] if http else 'none'        # pin with no PIN set yet refuses (403), and the findings say so
        after = {'domain': domain, 'protocol': protocol, 'waf': def_waf if http else 'none (not HTTP)',
                 'login': def_login, 'state': 'new', 'access': NOBODY, 'balance': def_bal}
        kept = {'name': name, 'domain': domain, 'protocol': protocol}
        if def_bal != 'round_robin':
            kept['balance'] = def_bal
        if audience != 'public':
            kept['audience'] = audience
            after['audience'] = _audience_text(audience, name)
        if p.get('zone'):
            kept['zone'] = _internal_zone(conn, p['zone'], audience)
            _not_devices_dns(conn, f'{name}.{kept["zone"]}')
            after['internal name'] = f'{name}.{kept["zone"]} (remote devices, and the internal domain\'s DNS)'
        if audience != 'private':
            _not_devices_dns(conn, domain)
        if http:
            after['rate limit'], after['paranoia'] = defs['rate_limit'], defs['paranoia']
            if def_waf != 'block':
                kept['waf_mode'] = def_waf
            if defs['rate_limit'] != compile_nginx.DEFAULT_RATE:
                kept['rate_limit'] = defs['rate_limit']
            if defs['paranoia'] != 1:
                kept['paranoia'] = defs['paranoia']
            if def_login != 'none':
                kept['login'] = def_login
            if p.get('port') is not None:
                raise PlanError('an HTTP resource is served on 443 (and 80 for its certificate): it has no port of its own')
        else:
            kept['port'] = after['port'] = _stream_port(conn, protocol, p.get('port'), audience)
        if 'profile' in p:
            prof = _web_profile(p, protocol, audience)
            prof.pop('pin_rotated', None)
            kept.update(prof)
            after.update(profile=kept['profile'], login=kept['login'], access=compile_nginx.access_summary(kept['rules'], kept['login']),
                         rules=[edgeexits.rule_text(r) for r in kept['rules']], HTTPS='443, automatic certificate on the exit')
            if kept['profile'] == 'pin':
                after['PIN / password'] = 'set (new)'
        else:
            def_rules = edgepolicy.defaults_rules_for_protocol(conn, protocol)
            if def_rules:
                kept['rules'] = def_rules
                after['rules'] = [edgeexits.rule_text(r) for r in def_rules]
                after['access'] = compile_nginx.access_summary(def_rules, kept.get('login', 'none'))
            elif http and audience == 'public' and defs['profile'] in ('public', 'authenticated', 'groups'):
                dp = {'profile': defs['profile'], **({'groups': defs['profile_groups']} if defs['profile'] == 'groups' else {})}
                kept.update(_web_profile(dp, protocol, audience))
                after.update(profile=kept['profile'], login=kept['login'], access=compile_nginx.access_summary(kept['rules'], kept['login']),
                             rules=[edgeexits.rule_text(r) for r in kept['rules']], HTTPS='443, automatic certificate on the exit')
        where = domain if http else f'{domain} port {kept["port"]}'
        return (kept, [_change(conn, f'resource:{name}', after)],
                f'add {"private " if audience == "private" else ""}resource {name} ({where}; the exit speaks {protocol} to its targets)')
    if kind == 'resource-change':
        name = _need(p.get('name'), 'the resource name', RESOURCE_NAME)
        before = current(conn, f'resource:{name}')
        if not before:
            raise PlanError(f'no resource {name}', 404)
        after, kept = dict(before), {'name': name}
        http = before['protocol'] in ('http', 'https')
        if p.get('protocol') is not None:
            if p['protocol'] not in PROTOCOLS:
                raise PlanError(f'the protocol (what the exit speaks to its targets) is one of {", ".join(PROTOCOLS)}')
            if _protocol_class(p['protocol']) != _protocol_class(before['protocol']):
                raise PlanError(f'{name} is {before["protocol"]}: between http or https and tcp or udp a resource is another kind of '
                                'thing (an HTTP one is served by its domain on 443 with a WAF, a sign-in and HTTP rules; a TCP or UDP one '
                                f'on a port of its own, with none of them). Remove it and add it again as {p["protocol"]}: its exits, '
                                'targets and rules go with it, so note them first')
            if p['protocol'] != before['protocol']:
                kept['protocol'] = after['protocol'] = p['protocol']
        protocol = kept.get('protocol', before['protocol'])
        if p.get('waf_mode') is not None:
            if not http:
                raise PlanError(f'{name} is {before["protocol"]}: a TCP or UDP resource has no WAF')
            if p['waf_mode'] not in WAF_MODES:
                raise PlanError('the WAF mode is block or detect')
            kept['waf_mode'] = after['waf'] = p['waf_mode']
            after.pop('detect until', None)
            if p['waf_mode'] == 'detect':
                days = p.get('detect_days')
                if type(days) is not int or not 1 <= days <= MAX_DETECT_DAYS:
                    raise PlanError(f'detect is for 1 to {MAX_DETECT_DAYS} days, then block comes back')
                kept['detect_days'] = days
                after['detect until'] = time.strftime('%Y-%m-%d', time.gmtime(now + days * 86400))
        if p.get('login') is not None:
            if p['login'] not in LOGINS:
                raise PlanError('the login is none, authelia or pin')
            if p['login'] != 'none' and not http:
                raise PlanError('only an HTTP resource can have a login in front of it')
            kept['login'] = after['login'] = p['login']
        if p.get('balance') is not None:
            if p['balance'] not in BALANCES:
                raise PlanError(f'the balance is one of {", ".join(BALANCES)}')
            if p['balance'] == 'ip_hash' and any(t['backup'] for t in edgesites.targets(conn, resource=name)):
                raise PlanError('ip_hash does not go with a backup target: remove the backup flag first')
            kept['balance'] = after['balance'] = p['balance']
        if p.get('rate_limit') is not None:
            if not http:
                raise PlanError('a rate limit is for HTTP resources')
            try:
                compile_nginx.rate(p['rate_limit'])
            except compile_nginx.CompileError as exc:
                raise PlanError(str(exc)) from None
            kept['rate_limit'] = after['rate limit'] = p['rate_limit']
        if p.get('paranoia') is not None:
            if not http or type(p['paranoia']) is not int or not 1 <= p['paranoia'] <= 4:
                raise PlanError('the paranoia level of an HTTP resource\'s WAF is 1 to 4')
            kept['paranoia'] = after['paranoia'] = p['paranoia']
        if p.get('forward_identity') is not None:
            if not http or type(p['forward_identity']) is not bool:
                raise PlanError('forward_identity is true or false, for an HTTP resource')
            kept['forward_identity'] = p['forward_identity']
            after.pop('identity to targets', None)
            if p['forward_identity']:
                after['identity to targets'] = 'Remote-User, Remote-Groups, Remote-Name and Remote-Email, from the sign-in'
        if p.get('exclusions') is not None:
            ex = p['exclusions']
            if not http or not isinstance(ex, list) or len(ex) > 200 or any(type(x) is not int or not 1 <= x <= 999999 for x in ex):
                raise PlanError('WAF exclusions are a list of CRS rule ids, for an HTTP resource')
            kept['exclusions'] = sorted(set(ex))
            after.pop('WAF exclusions', None)
            if kept['exclusions']:
                after['WAF exclusions'] = kept['exclusions']
        if p.get('audience') is not None:
            was = 'private' if 'private:' in str(before.get('audience', '')) else ('both' if before.get('audience') else 'public')
            if p['audience'] not in AUDIENCES:
                raise PlanError(f'the audience is one of {", ".join(AUDIENCES)}')
            if p['audience'] != was and 'private' in (p['audience'], was):
                raise PlanError('a private resource has no public domain, and a public one has one: between private and the others, '
                                'remove the resource and add it again (both is a public resource remote devices reach too)')
            if p['audience'] == 'both' and protocol in ('tcp', 'udp') and before.get('port') == 53:
                raise PlanError('port 53 on the exit\'s client address is the remote devices\' DNS')
            if p['audience'] == 'both' and protocol == 'tcp' and before.get('port') == edgedevices.ADMIN_PORT:
                raise PlanError(f'tcp {edgedevices.ADMIN_PORT} on the exit\'s client address is the controller\'s own page')
            kept['audience'] = p['audience']
            after.pop('audience', None)
            if p['audience'] != 'public':
                after['audience'] = _audience_text(p['audience'], name)
        if 'zone' in p:
            aud = p.get('audience') or ('private' if 'private:' in str(before.get('audience', '')) else ('both' if before.get('audience') else 'public'))
            kept['zone'] = _internal_zone(conn, p['zone'], aud) if p['zone'] else None
            if kept['zone']:
                _not_devices_dns(conn, f'{name}.{kept["zone"]}')
            after.pop('internal name', None)
            if kept['zone']:
                after['internal name'] = f'{name}.{kept["zone"]} (remote devices, and the internal domain\'s DNS)'
        if not http and 'protocol' in kept:
            try:
                _stream_switch(conn, name, protocol, kept.get('audience'))
            except (edgesites.SiteError, edgeexits.ExitConfError) as exc:
                raise PlanError(f'{name} cannot be {protocol}: {exc}') from None
        if after == before:
            raise PlanError('that changes nothing')
        return (kept, [_change(conn, f'resource:{name}', after)], f'change resource {name}'
                + (f': the exit speaks {protocol} to its targets, not {before["protocol"]}' if 'protocol' in kept else ''))
    if kind == 'resource-remove':
        name = _need(p.get('name'), 'the resource name', RESOURCE_NAME)
        if not current(conn, f'resource:{name}'):
            raise PlanError(f'no resource {name}', 404)
        return {'name': name}, [_change(conn, f'resource:{name}', None)], f'remove resource {name} and its targets'
    if kind == 'exit-endpoint':
        name = _need(p.get('name'), 'the exit\'s name', tokens.NAME)
        before = current(conn, f'exit:{name}')
        if not before:
            raise PlanError(f'{name} is not an exit on the edge network', 404)
        try:
            address, port = edgenet.parse_endpoint(p.get('endpoint'))
        except edgenet.NetError as exc:
            raise PlanError(str(exc)) from None
        network = edgenet.load(conn)
        after = {**before, 'endpoint': edgenet.sfnet.format_endpoint(address, port or network['port'])}
        kept = {'name': name, 'endpoint': f'[{address}]:{port}' if ':' in address and port else (f'{address}:{port}' if port else address)}
        if 'controller_endpoint' in p:
            ce = str(p.get('controller_endpoint') or '').strip()
            after.pop('the controller calls it at', None)
            if ce:
                try:
                    ca, cp = edgenet.parse_endpoint(ce)
                except edgenet.NetError as exc:
                    raise PlanError(str(exc)) from None
                after['the controller calls it at'] = edgenet.sfnet.format_endpoint(ca, cp or network['port'])
            kept['controller_endpoint'] = ce
        if after == before:
            raise PlanError('that changes nothing')
        return (kept, [_change(conn, f'exit:{name}', after)], f'sites call exit {name} at {after["endpoint"]}'
                + (f'; the controller at {after["the controller calls it at"]}' if after.get('the controller calls it at') else ''))
    if kind == 'net-renew':
        network = edgenet.load(conn)
        if network is None:
            raise PlanError('there is no edge network yet: it is made when the first node enrols')
        node = p.get('node') or None
        if node is not None and not edgenet.member(network, _need(node, 'the node name', tokens.NAME)):
            raise PlanError(f'{node} is not on the edge network', 404)
        n = len([x for x in edgenet.pairs(network, edgenet.links(conn)) if node is None or node in x.split('\n')])
        if not n:
            raise PlanError('no pair of peers has a key to renew')
        before = current(conn, 'net:keys')
        after = {**before, 'asked to renew': f'{n} pair(s): new keys, sealed to both ends, at the next publish (right after this plan)'}
        return {'node': node} if node else {}, [_change(conn, 'net:keys', after)], \
            f'new preshared keys for {"every pair of " + node if node else "every pair"} on the edge network'
    if kind in ('rules-set', 'list-set', 'list-remove', 'acme-set'):
        try:
            return _plan_rules(conn, kind, p)
        except edgeexits.ExitConfError as exc:
            raise PlanError(str(exc), 404 if str(exc).startswith('no ') else 400) from None
    if kind == 'device-add':
        try:
            kept = edgedevices.check_add(conn, p)
        except edgedevices.DeviceError as exc:
            raise PlanError(str(exc)) from None
        how = 'a key made here, shown once' if kept['make'] else 'the public key it made'
        after = edgedevices.plan_after(kept)
        if devicedns.on(conn, kept['exit']):
            after['encrypted DNS'] = ('its token made when applied, shown once with its setup; kept as SHA-256 only'
                                      if devicedns.of(conn, kept['exit'])['auth'] == 'token' else 'its setup shown with its configuration')
        return (kept, [_change(conn, f'device:{kept["name"]}', after)],
                f'add device {kept["name"]} for {kept["owner"]} on exit {kept["exit"]} ({how})')
    if kind == 'device-revoke':
        name = _need(p.get('name'), 'the device name', edgedevices.NAME)
        before = current(conn, f'device:{name}')
        if not before:
            raise PlanError(f'no device {name}', 404)
        return ({'name': name}, [_change(conn, f'device:{name}', None)],
                f'revoke device {name} of {before["owner"]}: exit {before["exit"]} drops it at the bundle this plan publishes')
    if kind == 'admin-page-set':
        on = p.get('on')
        if not isinstance(on, bool):
            raise PlanError('on is true or false')
        if on == edgedevices.admin_on(conn):
            raise PlanError('that changes nothing')
        after = ({'the page as a private resource': f'on, as {edgedevices.private_name(edgedevices.ADMIN)}:{edgedevices.ADMIN_PORT} on each '
                                                    'exit\'s client address',
                  'reached by': 'the remote devices of people with an admin, operator or viewer role, through the sign-in service'}
                 if on else {'the page as a private resource': 'off: reached on the address it is published on only'})
        return {'on': on}, [_change(conn, 'settings:admin_page', after)], \
            f'the controller\'s own page for remote devices: {"on" if on else "off"}'
    if kind == 'deploy-kit':
        from . import standalone
        try:
            return standalone.plan(conn, p, lambda obj, after: _change(conn, obj, after))
        except standalone.KitError as exc:
            raise PlanError(str(exc)) from None
    if kind in SITE_KINDS:
        try:
            return _plan_site(conn, kind, p)
        except (edgesites.SiteError, tokens.TokenError) as exc:
            raise PlanError(str(exc), 404 if str(exc).startswith('no ') else 400) from None
    if kind in ('ban-set', 'never-ban-set'):
        key, obj = (edgeexits.BANS_KEY, 'settings:bans') if kind == 'ban-set' else (edgeexits.NEVER_KEY, 'settings:never_ban')
        try:
            entries = edgeexits.check_bans(p.get('entries'), 'ban' if kind == 'ban-set' else 'never-ban',
                                           edgeexits.bans(conn, edgeexits.NEVER_KEY) if kind == 'ban-set' else None)
            if kind == 'never-ban-set':
                edgeexits.check_bans([b['address'] for b in edgeexits.bans(conn)], 'ban', entries)
        except edgeexits.ExitConfError as exc:
            raise PlanError(str(exc)) from None
        before = current(conn, obj)
        after = {'entries': [f'{b["address"]}' + (f' ({b["comment"]})' if b['comment'] else '') for b in entries] or '(none)'}
        if after == before:
            raise PlanError('that changes nothing')
        what = 'the bans every exit drops' if kind == 'ban-set' else 'the addresses CrowdSec never bans'
        return {'entries': entries}, [_change(conn, obj, after)], f'{len(entries)} entr{"y" if len(entries) == 1 else "ies"}: {what}'
    if kind == 'login-set':
        exit_ = _need(p.get('exit'), 'the exit\'s name', tokens.NAME)
        before = current(conn, f'portal:{exit_}')
        if before is None:
            raise PlanError(f'no exit {exit_} is enrolled', 404)
        portal = None
        if p.get('portal'):
            try:
                portal = edgelogin.check_portal(conn, exit_, p['portal'])
            except edgelogin.LoginError as exc:
                raise PlanError(str(exc)) from None
        after = {'sign-in portal': portal or '(none: rules that need a sign-in refuse)'}
        if portal:
            after['session cookie for'] = edgelogin.cookie_domain(portal)
            after['DNS record'] = _portal_dns(conn, exit_, portal)
            on = set(resourceexits.resources_on(conn, exit_))
            outside = [r[0] for r in conn.execute("SELECT name, domain FROM edge_resources WHERE protocol IN ('http', 'https') ORDER BY name").fetchall()
                       if r[0] in on and edgelogin.outside({'cookie_domain': after['session cookie for']}, r[1])]
            if outside:
                after['not under it (their sign-in refuses)'] = outside
        if after == before:
            raise PlanError('that changes nothing')
        return {'exit': exit_, 'portal': portal}, [_change(conn, f'portal:{exit_}', after)], \
            f'exit {exit_}\'s sign-in portal: {portal or "none"}'
    if kind == 'failover-set':
        try:
            kept = exithealth.check_settings(p)
        except exithealth.HealthError as exc:
            raise PlanError(str(exc)) from None
        before = current(conn, 'settings:failover')
        after = exithealth.text({**exithealth.settings(conn), **kept})
        if after == before:
            raise PlanError('that changes nothing')
        return kept, [_change(conn, 'settings:failover', after)], 'how the records follow the exits\' health'
    if kind == 'alerts-set':
        try:
            kept = monitor.check_settings(p)
        except monitor.MonitorError as exc:
            raise PlanError(str(exc)) from None
        before = current(conn, 'settings:alerts')
        th = {**before['thresholds'], **kept.get('thresholds', {})}
        n = monitor.notify_settings(conn)
        e = kept.get('email', n['email'])
        after = {'thresholds': th, 'webhook': kept.get('webhook', n['webhook']) or '(none)',
                 'email': f'to {e["to"]} from {e["from"]} via {e["host"]}:{e["port"]}' + (f' as {e["user"]}' if e['user'] else '') if e['to'] else '(none)'}
        if after == before:
            raise PlanError('that changes nothing')
        return kept, [_change(conn, 'settings:alerts', after)], 'the alerts\' thresholds and where they are sent'
    if kind == 'brand-change':
        before, after, kept = current(conn, 'settings:brand'), {}, {}
        try:
            if p.get('display_name') is not None:
                kept['display_name'] = brand.check_name(p['display_name'])
            for what in ('logo', 'favicon'):
                if p.get(what) is not None:
                    data = brand.decode(p[what], what, ico=what == 'favicon')
                    kept[what] = base64.b64encode(data).decode()
        except brand.BrandError as exc:
            raise PlanError(str(exc)) from None
        after = dict(before)
        if 'display_name' in kept:
            after['display name'] = kept['display_name'] or '(none: no name is shown)'
        for what in ('logo', 'favicon'):
            if what in kept:
                after[what] = brand.fingerprint_of(base64.b64decode(kept[what]))
        if after == before:
            raise PlanError('that changes nothing')
        return kept, [_change(conn, 'settings:brand', after)], 'change the display name and images'
    raise PlanError(f'no such kind of plan: {kind}')


def _web_profile(p, protocol, audience, existing_pin: dict | None = None):
    profile = p['profile']
    if 'rules' in p:
        raise PlanError('choose a profile or supply custom rules')
    if protocol not in compile_nginx.HTTP_PROTOCOLS or audience != 'public':
        raise PlanError('web profiles require a public HTTP or HTTPS resource')
    if profile not in ('public', 'authenticated', 'groups', 'pin'):
        raise PlanError('choose public, authenticated, groups or pin')
    rule = {'action': 'allow', 'match': {'source': ['any']}}
    if profile == 'groups':
        rule.update(action='require-group', groups=p.get('groups'))
    try:
        rules = accessrules.validate_rules([rule], 'http')
    except accessrules.AccessError as exc:
        raise PlanError(str(exc)) from None
    out = {'profile': profile, 'login': 'none' if profile == 'public' else ('pin' if profile == 'pin' else 'authelia'), 'rules': rules}
    if profile == 'pin':
        secret = p.get('pin')
        if secret is not None and secret != '':
            try:
                hashed = exitpin.hash_pin(secret)
            except exitpin.PinError as exc:
                raise PlanError(str(exc)) from None
            out['pin_hash'] = hashed
            out['pin_version'] = exitpin.pin_version(hashed)
            out['pin_rotated'] = True
        elif existing_pin and existing_pin.get('set'):
            out['pin_hash'] = existing_pin['hash']
            out['pin_version'] = existing_pin['version']
        else:
            raise PlanError('enter a PIN or password (4 to 128 characters)')
        try:
            out['pin_ttl'] = exitpin.check_ttl(p.get('pin_ttl') if p.get('pin_ttl') is not None else (existing_pin or {}).get('ttl'))
            out['pin_label'] = exitpin.check_label(p.get('pin_label') if 'pin_label' in p else (existing_pin or {}).get('label', ''))
        except exitpin.PinError as exc:
            raise PlanError(str(exc)) from None
    return out


def _plan_rules(conn, kind: str, p: dict) -> tuple[dict, list[dict], str]:
    if kind == 'rules-set':
        name = _need(p.get('resource'), 'the resource name', RESOURCE_NAME)
        before = current(conn, f'rules:{name}')
        if before is None:
            raise PlanError(f'no resource {name}', 404)
        res = edgeexits.resource_row(conn, name)
        params = {'resource': name}
        if 'profile' in p:
            params.update(_web_profile(p, res['protocol'], res['audience'], existing_pin=edgepolicy.pin_info(conn, name)))
        else:
            params['rules'] = edgeexits.check_rules(conn, name, p.get('rules'))
        rules = params['rules']
        login = params.get('login', res['login'])
        after = {'rules': [f'{i}. {edgeexits.rule_text(r)}' for i, r in enumerate(rules, 1)] or '(none)', 'then': 'deny',
                 'access': compile_nginx.access_summary(rules, login)}
        pin_changed = bool(params.pop('pin_rotated', False)) or (
            params.get('profile') == 'pin' and (params.get('pin_ttl') != res['pin_ttl'] or params.get('pin_label', '') != res['pin_label']))
        if login == res['login'] and rules == edgeexits.rules_of(conn, name) and not pin_changed:
            raise PlanError('that changes nothing')
        changes = [_change(conn, f'rules:{name}', after)]
        if 'profile' in params:
            resource = current(conn, f'resource:{name}')
            res_after = {**resource, 'login': login, 'access': after['access']}
            if params['profile'] == 'pin':
                res_after['PIN / password'] = 'set (rotated)' if pin_changed and res['pin_configured'] else 'set'
            changes.append(_change(conn, f'resource:{name}', res_after))
        portal = edgelogin.portal_of(conn, res['exit']) if res['exit'] else None
        if portal and edgelogin.outside(portal, res['domain']):
            portal = None
        pin_ok = bool(res['pin_configured'] or params.get('pin_hash'))
        found = compile_nginx.findings({**res, 'login': login, 'rules': rules, 'signin': portal, 'pin_configured': pin_ok}, edgeexits.lists_of(conn))
        if found:
            after['findings'] = [f['text'] for f in found]
        summary = f'{len(rules)} access rule(s) for {name}, then deny'
        if 'profile' in params:
            summary = f'replace rules for {name} with the {params["profile"]} HTTPS profile'
        return params, changes, summary
    if kind == 'list-set':
        rec = edgeexits.check_list(conn, p.get('name'), p.get('entries'), p.get('comment') or '')
        before = current(conn, f'list:{rec["name"]}')
        after = {'entries': rec['entries'] or '(empty)', 'comment': rec['comment'], 'used by': edgeexits.used_by(conn, rec['name']) or '(nothing)'}
        if after == before:
            raise PlanError('that changes nothing')
        return rec, [_change(conn, f'list:{rec["name"]}', after)], f'{"change" if before else "make"} rule list {rec["name"]}'
    if kind == 'list-remove':
        name = _need(p.get('name'), 'the list name', accessrules.LIST_NAME)
        if not current(conn, f'list:{name}'):
            raise PlanError(f'no list {name}', 404)
        users = edgeexits.used_by(conn, name)
        if users:
            raise PlanError(f'list {name} is named by the rules of {", ".join(users)}: take it out of them first')
        return {'name': name}, [_change(conn, f'list:{name}', None)], f'remove rule list {name}'
    a = edgeexits.check_acme(p.get('email'), p.get('directory'))
    before = current(conn, 'settings:acme')
    after = {'account email': a.get('email') or '(none: the authority sends no expiry warnings)',
             'directory': a.get('directory') or edgeexits_default_directory()}
    if after == before:
        raise PlanError('that changes nothing')
    return a, [_change(conn, 'settings:acme', after)], 'the ACME account the exits get certificates with'


SITE_KINDS = ('site-add', 'site-allow', 'site-retire', 'target-add', 'target-remove', 'resource-exit', 'exit-drain')


def _target_obj(t: dict) -> str:
    return f'target:{t["resource"]}/{t["site"]}/{edgesites.target_text(t["address"], t["port"], t["proto"])}'


def _plan_site(conn, kind: str, p: dict) -> tuple[dict, list[dict], str]:
    if kind == 'site-add':
        name, host, allowed = edgesites.check_add(conn, p.get('name'), p.get('host'), p.get('allowed'))
        enrolled = conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'site'", (name,)).fetchone()
        way = {'kept': {}, 'shown': {}} if enrolled else _way_in(conn, 'site', p)
        after = {'host': host or '(not named)', 'allows': allowed or '(nothing yet)',
                 'connector': 'enrolled' if enrolled else
                 f'not enrolled yet: a one-time token for it, shown once when this plan is applied, good for {tokens.HOURS} hours',
                 'targets': 0, **way['shown']}
        return ({'name': name, 'host': host, 'allowed': allowed, **way['kept']}, [_change(conn, f'site:{name}', after)],
                f'add site {name}' + ('' if enrolled else ': a one-time token for its connector'))
    if kind == 'site-allow':
        name = _need(p.get('name'), 'the site name', tokens.NAME)
        allowed = edgesites.check_allow(conn, name, p.get('allowed'))
        before = current(conn, f'site:{name}')
        after = {**before, 'allows': allowed or '(nothing yet)'}
        if after == before:
            raise PlanError('that changes nothing')
        return {'name': name, 'allowed': allowed}, [_change(conn, f'site:{name}', after)], f'change what site {name} allows'
    if kind == 'site-retire':
        name = _need(p.get('name'), 'the site name', tokens.NAME)
        edgesites.check_retire(conn, name)
        changes = [_change(conn, f'site:{name}', {'state': 'retired'})]
        changes += [_change(conn, _target_obj(t), None) for t in edgesites.targets(conn, name)]
        if current(conn, f'node:{name}'):
            changes.append(_change(conn, f'node:{name}', None))
        return {'name': name}, changes, f'retire site {name}: its targets, its connector and its place on the edge network'
    if kind == 'target-add':
        t = edgesites.check_target(conn, p.get('resource'), p.get('site'), p.get('address'), p.get('port'))
        obj = _target_obj(t)
        if current(conn, obj):
            raise PlanError(f'{t["resource"]} has that target already')
        ok_site, why_site = edgepolicy.site_may_serve_resource(conn, t['site'], t['resource'])
        if not ok_site:
            raise PlanError(why_site, 403)
        exits = resourceexits.names_of(conn, t['resource'])
        for ex in exits:
            ok_pair, why_pair = edgepolicy.exit_may_route_site(conn, ex, t['site'], t['resource'])
            if not ok_pair:
                raise PlanError(why_pair, 403)
        weight, backup = p.get('weight', 1), bool(p.get('backup'))
        if type(weight) is not int or not 1 <= weight <= 100:
            raise PlanError('a target\'s weight is 1 to 100')
        res = edgeexits.resource_row(conn, t['resource'])
        if backup and res['balance'] == 'ip_hash':
            raise PlanError('a backup target does not go with ip_hash balancing: change the balance first')
        after = {'listens on': 'a port of the site\'s edge network address, picked when this plan is applied',
                 'exits that may reach it': exits or '(none yet)', 'weight': weight,
                 'backup': 'yes: only when every other target is down' if backup else 'no'}
        return ({**{k: t[k] for k in ('resource', 'site', 'address', 'port')}, 'weight': weight, 'backup': backup}, [_change(conn, obj, after)],
                f'{t["resource"]} forwards to {edgesites.target_text(t["address"], t["port"], t["proto"])} on site {t["site"]}')
    if kind == 'target-remove':
        t = edgesites.check_target(conn, p.get('resource'), p.get('site'), p.get('address'), p.get('port'))
        obj = _target_obj(t)
        if not current(conn, obj):
            raise PlanError(f'{t["resource"]} has no such target', 404)
        return ({k: t[k] for k in ('resource', 'site', 'address', 'port')}, [_change(conn, obj, None)],
                f'{t["resource"]} no longer forwards to {edgesites.target_text(t["address"], t["port"], t["proto"])} on site {t["site"]}')
    if kind == 'resource-exit':
        name = _need(p.get('name'), 'the resource name', RESOURCE_NAME)
        before = current(conn, f'route:{name}')
        if not before:
            raise PlanError(f'no resource {name}', 404)
        kept, after = {'name': name}, dict(before)
        try:
            if p.get('exits') is not None:
                if p.get('exit') is not None or p.get('standby') is not None:
                    raise PlanError('give exits, or exit and standby as before, not both')
                entries = resourceexits.check(conn, p['exits'])
            elif p.get('exit') is not None or p.get('standby') is not None:
                for what in ('exit', 'standby'):
                    if p.get(what):
                        _need(p[what], f'the {what} exit\'s name', tokens.NAME)
                        if not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (p[what],)).fetchone():
                            raise PlanError(f'{p[what]} is not an enrolled exit')
                entries = resourceexits.from_legacy(conn, name, p.get('exit'), p.get('standby'))
            else:
                entries = None
        except resourceexits.ExitsError as exc:
            raise PlanError(str(exc)) from None
        if entries is not None:
            res_sites = sorted({t['site'] for t in edgesites.targets(conn, resource=name)})
            for entry in entries:
                ok_res, why_res = edgepolicy.exit_may_route_resource(conn, entry['exit'], name)
                if not ok_res:
                    raise PlanError(why_res, 403)
                for s in res_sites:
                    ok_pair, why_pair = edgepolicy.exit_may_route_site(conn, entry['exit'], s, name)
                    if not ok_pair:
                        raise PlanError(why_pair, 403)
            kept['exits'] = entries
            after['exits'] = resourceexits.text(entries)
        if p.get('dns_pinned') is not None:
            if type(p['dns_pinned']) is not bool:
                raise PlanError('dns_pinned is true or false')
            kept['dns_pinned'] = p['dns_pinned']
            after['DNS records'] = _pin_text(p['dns_pinned'])
        if after == before:
            raise PlanError('that changes nothing')
        if entries is not None and entries and not any(e['role'] == 'active' for e in entries):
            after['note'] = 'no active exit: its records hold its standbys (or keep what they had) until one is listed'
        names = [e['exit'] for e in entries] if entries is not None else resourceexits.names_of(conn, name)
        return kept, [_change(conn, f'route:{name}', after)], (f'{name} is served from {", ".join(names)}' if names else f'{name} is served from no exit') \
            + (' (records pinned)' if kept.get('dns_pinned') else ' (records follow the exits)' if kept.get('dns_pinned') is False else '')
    if kind == 'exit-drain':
        name = _need(p.get('exit'), 'the exit\'s name', tokens.NAME)
        before = current(conn, f'drain:{name}')
        if before is None:
            raise PlanError(f'no exit {name} is enrolled', 404)
        on = p.get('drain', True)
        if type(on) is not bool:
            raise PlanError('drain is true or false')
        rs = resourceexits.resources_on(conn, name)
        if not rs:
            raise PlanError(f'{name} serves nothing: there is nothing to drain')
        roles = {r: resourceexits.role_on(conn, r, name) for r in rs}
        if on:
            after = {'drained': 'yes: out of DNS for every resource it serves, still configured', 'roles': [f'{r}: drain' for r in rs]}
        else:
            rows = {r[0]: r[1] for r in conn.execute('SELECT resource, drained_from FROM edge_resource_exits WHERE exit = ?', (name,)).fetchall()}
            after = {'drained': 'no', 'roles': [f'{r}: {rows.get(r) or roles[r]}' for r in rs]}
        if after == before:
            raise PlanError('that changes nothing')
        alone = [r for r in rs if on and not any(e['exit'] != name and e['role'] != 'drain' for e in resourceexits.exits_of(conn, r))]
        if alone:
            after['note'] = f'{", ".join(alone)} have no other exit in DNS: their records keep what they had (never empty)'
        return {'exit': name, 'drain': on}, [_change(conn, f'drain:{name}', after)], f'{"drain" if on else "undrain"} exit {name}'
    raise PlanError(f'no such kind of plan: {kind}')        # pragma: no cover


def _row(r) -> dict:
    return {'id': r[0], 'kind': r[1], 'params': json.loads(r[2]), 'changes': json.loads(r[3]), 'summary': r[4], 'state': r[5],
            'created_at': r[6], 'created_by': r[7], 'decided_at': r[8], 'decided_by': r[9],
            'result': json.loads(r[10]) if r[10] else None}


def shown(plan: dict) -> dict:
    """The plan as the API gives it: without a PIN's hash, from which a short PIN is quickly found."""
    def clean(params: dict) -> dict:
        out = {k: v for k, v in params.items() if k not in ('pin_hash', 'pin_version')}
        if 'steps' in out:                                      # a service-publish plan's steps, each with params of its own
            out['steps'] = [{**s, 'params': clean(s['params'])} for s in out['steps']]
        return out
    return {**plan, 'params': clean(plan['params'])}


_SELECT = ('SELECT plan_id, kind, params_json, changes_json, summary, state, created_at, created_by, decided_at, decided_by, result_json '
           'FROM edge_plans')


def get(conn: sqlite3.Connection, plan_id: int) -> dict | None:
    row = conn.execute(_SELECT + ' WHERE plan_id = ?', (plan_id,)).fetchone()
    return _row(row) if row else None


def listing(conn: sqlite3.Connection, limit: int = 50, *, pending: bool = False) -> list[dict]:
    if pending:
        return [_row(r) for r in conn.execute(_SELECT + " WHERE state = 'planned' ORDER BY plan_id").fetchall()]
    return [_row(r) for r in conn.execute(_SELECT + ' ORDER BY plan_id DESC LIMIT ?', (limit,)).fetchall()]


def make(ctl, conn: sqlite3.Connection, kind, params, actor: str, permissions, now: int | None = None) -> dict:
    """A new plan, stored and audited. Nothing else changes."""
    now = int(now or time.time())
    if kind not in KINDS:
        raise PlanError(f'no such kind of plan: {str(kind)[:40]}')
    if PERMISSION[kind] not in permissions:
        raise PlanError(f'your account may not plan {kind}', 403)
    if not isinstance(params, dict):
        raise PlanError('params is an object')
    with store.tx(conn):
        if kind in edgedns.KINDS:
            try:
                kept, changes, summary = edgedns.plan(ctl, conn, kind, params, now)
            except edgedns.DnsError as exc:
                raise PlanError(str(exc), exc.status) from None
        elif kind in edgeworkers.KINDS:
            try:
                kept, changes, summary = edgeworkers.plan(ctl, conn, kind, params, now)
            except edgeworkers.WorkerPlanError as exc:
                raise PlanError(str(exc), exc.status) from None
        elif kind in devicedns.KINDS:
            try:
                kept, changes, summary = devicedns.plan(ctl, conn, kind, params, now)
            except devicedns.DnsClientError as exc:
                raise PlanError(str(exc), exc.status) from None
        elif kind in sitedns.KINDS:
            try:
                kept, changes, summary = sitedns.plan(ctl, conn, kind, params, now)
            except sitedns.SiteDnsError as exc:
                raise PlanError(str(exc), exc.status) from None
        elif kind in edgepath.KINDS:
            try:
                kept, changes, summary = edgepath.plan(ctl, conn, kind, params, now)
            except edgepath.RingPlanError as exc:
                raise PlanError(str(exc), exc.status) from None
        elif kind in edgepolicy.KINDS:
            try:
                kept, changes, summary = edgepolicy.plan(conn, kind, params)
            except edgepolicy.PolicyError as exc:
                raise PlanError(str(exc), exc.status) from None
        elif kind in easypublish.KINDS:
            kept, changes, summary = easypublish.plan(ctl, conn, kind, params, actor, permissions, now)
        else:
            kept, changes, summary = _plan(conn, kind, params, now)
        cur = conn.execute('INSERT INTO edge_plans (kind, params_json, changes_json, summary, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?)',
                           (kind, json.dumps(kept, sort_keys=True), json.dumps(changes, sort_keys=True), summary, now, actor))
        ctl.audit(conn, actor, 'plan-new', 'ok', f'plan:{cur.lastrowid}', {'kind': kind, 'objects': [c['object'] for c in changes]})
    return get(conn, cur.lastrowid)


def discard(ctl, conn: sqlite3.Connection, plan_id: int, actor: str, permissions, now: int | None = None) -> dict:
    now = int(now or time.time())
    with store.tx(conn):
        plan = get(conn, plan_id)
        if not plan:
            raise PlanError('no such plan', 404)
        if PERMISSION[plan['kind']] not in permissions:
            raise PlanError(f'your account may not decide on {plan["kind"]}', 403)
        if plan['state'] != 'planned':
            raise PlanError(f'that plan is {plan["state"]} already', 409)
        conn.execute("UPDATE edge_plans SET state = 'discarded', decided_at = ?, decided_by = ? WHERE plan_id = ?", (now, actor, plan_id))
        ctl.audit(conn, actor, 'plan-discard', 'ok', f'plan:{plan_id}', {'kind': plan['kind']})
    return get(conn, plan_id)


def deny(ctl, conn: sqlite3.Connection, plan_id: int, actor: str, method: str) -> None:
    """A second factor the sign-in service did not take at apply: written down, the plan left as it is."""
    with store.tx(conn):
        plan = get(conn, plan_id)
        ctl.audit(conn, actor, 'plan-apply', 'denied', f'plan:{plan_id}',
                  {'kind': plan['kind'] if plan else None, 'why': 'the re-confirm was not taken', 'reconfirm': method})


def apply(ctl, conn: sqlite3.Connection, plan_id: int, actor: str, permissions, now: int | None = None, reconfirm: str = 'cli') -> dict:
    """Applies a plan the caller has had re-confirmed (reconfirm names how: authelia-totp, authelia-webauthn, or cli for the
    host's break-glass). Returns {plan, shown_once}: shown_once holds what is made now and never kept (a token), for the answer to
    this request only."""
    now = int(now or time.time())
    shown: dict = {}
    with store.tx(conn):
        plan = get(conn, plan_id)
        if not plan:
            raise PlanError('no such plan', 404)
        if PERMISSION[plan['kind']] not in permissions:
            raise PlanError(f'your account may not apply {plan["kind"]}', 403)
        if plan['kind'] in easypublish.KINDS and easypublish.may_apply(plan, permissions):
            raise PlanError(f'your account may not apply {easypublish.may_apply(plan, permissions)}, which this plan needs: ask an admin', 403)
        if plan['state'] != 'planned':
            raise PlanError(f'that plan is {plan["state"]}: make a new one', 409)
        why = None
        if now - plan['created_at'] > GOOD_FOR:
            why = 'it was made more than 24 hours ago'
        else:
            for c in plan['changes']:
                if current(conn, c['object']) != c['before']:
                    why = f'{c["object"]} has changed since the plan was made'
                    break
        if why:
            conn.execute("UPDATE edge_plans SET state = 'stale', decided_at = ?, decided_by = ?, result_json = ? WHERE plan_id = ?",
                         (now, actor, json.dumps({'why': why}), plan_id))
            ctl.audit(conn, actor, 'plan-apply', 'refused', f'plan:{plan_id}', {'kind': plan['kind'], 'why': why})
    if why:      # the refusal is kept: outside the block, so its transaction commits before the error goes back
        raise PlanError(f'the plan is stale: {why}. Make it again to see the diff as things are now.', 409)
    homes = []
    try:
        with store.tx(conn):
            result = _do(ctl, conn, plan, actor, now, shown)
            if plan['kind'] in FOLLOWS:
                moved = exithealth.follow(ctl, conn, now, cause=f'plan:{plan_id}', actor=actor)
                if moved:
                    result = {**result, 'records_follow': [{'resource': m['resource'], 'exits': m['after']} for m in moved]}
            if plan['kind'] in FOLLOWS or plan['kind'] == 'worker-attach':
                homes = edgeworkers.follow_homes(ctl, conn, now, cause=f'plan:{plan_id}', actor=actor)
                if homes:
                    result = {**result, 'worker_homes': [{'resource': m['resource'], 'home': m['after'], 'epoch': m['epoch']} for m in homes]}
            conn.execute("UPDATE edge_plans SET state = 'applied', decided_at = ?, decided_by = ?, result_json = ? WHERE plan_id = ?",
                         (now, actor, json.dumps(result, sort_keys=True), plan_id))
            ctl.audit(conn, actor, 'plan-apply', 'ok', f'plan:{plan_id}', {'kind': plan['kind'], 'reconfirm': reconfirm, **result})
    except APPLY_ERRORS as exc:
        with store.tx(conn):
            conn.execute("UPDATE edge_plans SET state = 'failed', decided_at = ?, decided_by = ?, result_json = ? WHERE plan_id = ?",
                         (now, actor, json.dumps({'why': str(exc)[:300]}), plan_id))
            ctl.audit(conn, actor, 'plan-apply', 'failed', f'plan:{plan_id}', {'kind': plan['kind'], 'why': str(exc)[:300]})
        raise PlanError(f'the plan could not be applied: {exc}', 409) from None
    dns = edgedns.settle(ctl, conn, now) if plan['kind'] in PUBLISHES or plan['kind'] in edgedns.KINDS else None
    published = ctl.publish(conn, actor, quiet=True) if plan['kind'] in PUBLISHES or homes or (dns or {}).get('republish') else None
    return {'plan': get(conn, plan_id), 'shown_once': shown, 'published': published, **({'dns': dns['zones']} if dns and dns['zones'] else {})}


def _do(ctl, conn, plan: dict, actor: str, now: int, shown: dict) -> dict:
    """The change itself, inside apply's transaction, each with its own audit entry. Returns what the plan's result keeps."""
    kind, p = plan['kind'], plan['params']
    if kind in edgedns.KINDS:
        return edgedns.do(ctl, conn, plan, actor, now, shown)
    if kind in edgeworkers.KINDS:
        return edgeworkers.do(ctl, conn, plan, actor, now)
    if kind in devicedns.KINDS:
        return devicedns.do(ctl, conn, plan, actor, now, shown)
    if kind in sitedns.KINDS:
        return sitedns.do(ctl, conn, plan, actor, now, shown)
    if kind in edgepath.KINDS:
        return edgepath.do(ctl, conn, plan, actor, now, shown)
    if kind in edgepolicy.KINDS:
        return edgepolicy.apply(ctl, conn, plan, actor, now)
    if kind in easypublish.KINDS:
        return easypublish.do(ctl, conn, plan, actor, now, shown)
    if kind == 'deploy-kit':
        from . import standalone
        return standalone.apply(ctl, conn, plan, actor, now, shown)
    if kind == 'token-new':
        from . import bootstrap
        shown['token'] = bootstrap.make_token(ctl, conn, p['name'], p['kind'], actor, now, replace=p['replace'], endpoint=p.get('endpoint'),
                                              ctl_endpoint=p.get('controller_endpoint'), via=p.get('via'))
        ctl.audit(conn, actor, 'token-new', 'ok', p['name'], {'kind': p['kind'], 'replace': p['replace'], 'plan': plan['id'],
                                                               'expires_at': now + tokens.HOURS * 3600})
        return {'expires_at': now + tokens.HOURS * 3600}
    if kind == 'node-remove':
        row = conn.execute('SELECT kind FROM edge_nodes WHERE name = ?', (p['name'],)).fetchone()
        bundles = conn.execute('DELETE FROM edge_bundles WHERE node = ?', (p['name'],)).rowcount
        conn.execute('DELETE FROM edge_tokens WHERE name = ? AND used_at IS NULL', (p['name'],))
        conn.execute('DELETE FROM edge_nonces WHERE node = ?', (p['name'],))
        conn.execute('DELETE FROM edge_nodes WHERE name = ?', (p['name'],))
        devicedns.forget(conn, p['name'])
        sitedns.forget(conn, p['name'])
        if row and row[0] in ('exit', 'site'):
            edgepolicy.remove_node(conn, p['name'], row[0])
        off = resourceexits.remove_exit(conn, p['name'])
        ctl.audit(conn, actor, 'node-remove', 'ok', p['name'], {'bundles': bundles, 'plan': plan['id'], **({'off_resources': off} if off else {})})
        network = edgenet.load(conn)
        if network and edgenet.remove(network, p['name']):
            edgenet.save(conn, network)
            ctl.audit(conn, actor, 'net-leave', 'ok', p['name'], {'plan': plan['id']})
        return {'bundles_removed': bundles}
    if kind == 'resource-add':
        http = p['protocol'] in ('http', 'https')
        waf = p.get('waf_mode', 'block') if http else 'none'
        paranoia = p.get('paranoia', 1) if http else 1
        rate_limit = p.get('rate_limit') if http else None
        balance = p.get('balance', 'round_robin')
        audience = p.get('audience') or 'public'
        used = {r[0] for r in conn.execute('SELECT relay_port FROM edge_resources WHERE relay_port IS NOT NULL').fetchall()}
        relay = next((x for x in range(compile_nginx.RELAY_PORTS[0], compile_nginx.RELAY_PORTS[1] + 1) if x not in used), None)
        conn.execute("INSERT INTO edge_resources (name, domain, protocol, waf_mode, paranoia, rate_limit, login, state, created_at, created_by, "
                     "public_port, balance, audience, zone, relay_port, pin_hash, pin_version, pin_ttl, pin_label) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (p['name'], p['domain'], p['protocol'], waf, paranoia, rate_limit, p.get('login', 'none'), now, actor,
                      p.get('port'), balance, audience, p.get('zone'), relay,
                      p.get('pin_hash'), p.get('pin_version'), p.get('pin_ttl', exitpin.DEFAULT_TTL), p.get('pin_label', '')))
        if 'rules' in p:
            edgeexits.set_rules(conn, p['name'], p['rules'])
            edgevisitors.know_rules(conn, p['name'], p['rules'], now)
        ctl.audit(conn, actor, 'resource-add', 'ok', p['name'], {'domain': p['domain'], 'protocol': p['protocol'], 'waf': waf, 'plan': plan['id'],
                                                                 **({'profile': p['profile']} if 'profile' in p else {}),
                                                                 **({'audience': audience} if audience != 'public' else {})})
        return {}
    if kind == 'resource-change':
        sets, args = ['updated_at = ?', 'updated_by = ?'], [now, actor]
        if 'waf_mode' in p:
            sets += ['waf_mode = ?', 'detect_until = ?']
            args += [p['waf_mode'], now + p['detect_days'] * 86400 if p['waf_mode'] == 'detect' else None]
        if p.get('protocol') in ('tcp', 'udp'):
            _stream_switch(conn, p['name'], p['protocol'], p.get('audience'))      # its targets, rules or port may have moved since
        for k, col in (('login', 'login'), ('balance', 'balance'), ('rate_limit', 'rate_limit'), ('paranoia', 'paranoia'),
                       ('forward_identity', 'forward_identity'), ('audience', 'audience'), ('zone', 'zone'), ('protocol', 'protocol')):
            if k in p:
                sets.append(f'{col} = ?')
                args.append(int(p[k]) if k == 'forward_identity' else p[k])
        if 'exclusions' in p:
            sets.append('exclusions_json = ?')
            args.append(json.dumps(p['exclusions']))
        conn.execute(f'UPDATE edge_resources SET {", ".join(sets)} WHERE name = ?', (*args, p['name']))
        ctl.audit(conn, actor, 'resource-change', 'ok', p['name'], {k: v for k, v in p.items() if k != 'name'} | {'plan': plan['id']})
        return {}
    if kind == 'device-add':
        network = edgenet.load(conn)
        row, once = edgedevices.add(conn, p, actor, now, avoid=[network['range']] if network else ())
        dns = devicedns.on_device_added(conn, row, now)
        if dns:
            once['dns'] = dns            # its encrypted DNS's setup, with its token: shown once with the configuration
        shown['device'] = once
        # never the private key or the preshared key: the public key, and where the private one was made
        ctl.audit(conn, actor, 'device-add', 'ok', p['name'], {'owner': row['owner'], 'exit': row['exit'], 'address': row['address'],
                                                               'public_key': row['wg_public'], 'key_made_here': row['key_made_here'],
                                                               'groups': row['groups'], 'preshared_key': 'sealed to the exit',
                                                               **({'encrypted_dns': 'given once, kept as its sha-256'} if dns and dns['token_included'] else {}),
                                                               'plan': plan['id']})
        return {'address': row['address'], 'public_key': row['wg_public'], 'key_made_here': row['key_made_here']}
    if kind == 'admin-page-set':
        edgedevices.set_admin(conn, p['on'])
        ctl.audit(conn, actor, 'admin-page-set', 'ok', 'settings:admin_page', {'on': p['on'], 'plan': plan['id']})
        return {}
    if kind == 'device-revoke':
        d = edgedevices.revoke(conn, p['name'], now)
        ctl.audit(conn, actor, 'device-revoke', 'ok', p['name'], {'owner': d['owner'], 'exit': d['exit'], 'address': d['address'],
                                                                  'public_key': d['wg_public'], 'plan': plan['id']})
        return {'address': d['address']}
    if kind == 'rules-set':
        if 'profile' in p:
            if 'pin_hash' in p:
                conn.execute('UPDATE edge_resources SET login = ?, pin_hash = ?, pin_version = ?, pin_ttl = ?, pin_label = ?, '
                             'updated_at = ?, updated_by = ? WHERE name = ?',
                             (p['login'], p['pin_hash'], p['pin_version'], p.get('pin_ttl', exitpin.DEFAULT_TTL),
                              p.get('pin_label', ''), now, actor, p['resource']))
            else:
                conn.execute('UPDATE edge_resources SET login = ?, updated_at = ?, updated_by = ? WHERE name = ?',
                             (p['login'], now, actor, p['resource']))
        edgeexits.set_rules(conn, p['resource'], p['rules'])
        edgevisitors.know_rules(conn, p['resource'], p['rules'], now)
        ctl.audit(conn, actor, 'rules-set', 'ok', p['resource'], {'rules': len(p['rules']), 'plan': plan['id'],
                                                                  'access': current(conn, 'resource:' + p['resource'])['access']})
        return {}
    if kind == 'list-set':
        edgeexits.set_list(conn, p, actor, now)
        ctl.audit(conn, actor, 'list-set', 'ok', p['name'], {'entries': len(p['entries']), 'plan': plan['id']})
        return {}
    if kind == 'list-remove':
        if edgeexits.used_by(conn, p['name']):
            raise edgeexits.ExitConfError(f'list {p["name"]} is named by a rule now')
        conn.execute('DELETE FROM edge_lists WHERE name = ?', (p['name'],))
        ctl.audit(conn, actor, 'list-remove', 'ok', p['name'], {'plan': plan['id']})
        return {}
    if kind == 'acme-set':
        store.set_setting(conn, edgeexits.ACME_KEY, json.dumps(p, sort_keys=True))
        ctl.audit(conn, actor, 'acme-set', 'ok', 'settings:acme', {'email': bool(p.get('email')), 'directory': p.get('directory'), 'plan': plan['id']})
        return {}
    if kind == 'resource-remove':
        conn.execute('DELETE FROM edge_rules WHERE resource = ?', (p['name'],))
        conn.execute('DELETE FROM edge_rule_hits WHERE resource = ?', (p['name'],))
        conn.execute('DELETE FROM edge_targets WHERE resource = ?', (p['name'],))
        conn.execute('DELETE FROM edge_resources WHERE name = ?', (p['name'],))
        resourceexits.remove_resource(conn, p['name'])
        edgeworkers.forget_resource(conn, p['name'])
        ctl.audit(conn, actor, 'resource-remove', 'ok', p['name'], {'plan': plan['id']})
        return {}
    if kind == 'exit-endpoint':
        network = edgenet.load(conn)
        m = edgenet.set_endpoint(network, p['name'], p['endpoint'])
        if 'controller_endpoint' in p:
            m = edgenet.set_ctl_endpoint(network, p['name'], p['controller_endpoint'] or None)
        edgenet.save(conn, network)
        ctl.audit(conn, actor, 'net-endpoint', 'ok', p['name'], {'endpoint': m['endpoint'], 'port': m.get('endpoint_port'), 'plan': plan['id']})
        return {}
    if kind == 'net-renew':
        network = edgenet.load(conn)
        renewed = edgenet.renew(conn, network, edgenet.links(conn), p.get('node'))
        ctl.audit(conn, actor, 'net-renew', 'ok', p.get('node'), {'pairs': [x.split('\n') for x in renewed], 'plan': plan['id']})
        return {'pairs': len(renewed)}
    if kind == 'site-add':
        enrolled = edgesites.add(conn, p['name'], p['host'], p['allowed'], actor, now)
        ctl.audit(conn, actor, 'site-add', 'ok', p['name'], {'host': p['host'], 'allowed': p['allowed'], 'plan': plan['id']})
        if enrolled:
            return {'enrolment': 'enrolled already'}
        from . import bootstrap
        shown['token'] = bootstrap.make_token(ctl, conn, p['name'], 'site', actor, now, via=p.get('via'))
        ctl.audit(conn, actor, 'token-new', 'ok', p['name'], {'kind': 'site', 'replace': False, 'plan': plan['id'],
                                                               'expires_at': now + tokens.HOURS * 3600})
        return {'enrolment': 'one-time code shown once', 'expires_at': now + tokens.HOURS * 3600}
    if kind == 'site-allow':
        # checked again with the protocols as they are now: a resource-change between tcp and udp may have been applied since
        edgesites.check_allow(conn, p['name'], p['allowed'])
        conn.execute('UPDATE edge_sites SET allowed_targets_json = ?, updated_at = ?, updated_by = ? WHERE name = ?',
                     (json.dumps(p['allowed']), now, actor, p['name']))
        ctl.audit(conn, actor, 'site-allow', 'ok', p['name'], {'allowed': p['allowed'], 'plan': plan['id']})
        return {}
    if kind == 'site-retire':
        targets = edgesites.retire(conn, p['name'], now)
        bundles = conn.execute('DELETE FROM edge_bundles WHERE node = ?', (p['name'],)).rowcount
        conn.execute('DELETE FROM edge_tokens WHERE name = ? AND used_at IS NULL', (p['name'],))
        conn.execute('DELETE FROM edge_nonces WHERE node = ?', (p['name'],))
        node = conn.execute("DELETE FROM edge_nodes WHERE name = ? AND kind = 'site'", (p['name'],)).rowcount
        sitedns.forget(conn, p['name'])
        edgepolicy.remove_node(conn, p['name'], 'site')
        network = edgenet.load(conn)
        left = bool(network and edgenet.remove(network, p['name']))
        if left:
            edgenet.save(conn, network)
        ctl.audit(conn, actor, 'site-retire', 'ok', p['name'], {'targets': targets, 'node_removed': bool(node), 'bundles': bundles,
                                                                 'left_network': left, 'plan': plan['id']})
        return {'targets_removed': targets}
    if kind == 'target-add':
        edgesites.check_target(conn, p['resource'], p['site'], p['address'], p['port'])     # again: its protocol may have changed since
        ok_site, why_site = edgepolicy.site_may_serve_resource(conn, p['site'], p['resource'])
        if not ok_site:
            raise edgepolicy.PolicyError(why_site, 403)
        for ex in resourceexits.names_of(conn, p['resource']):
            ok_pair, why_pair = edgepolicy.exit_may_route_site(conn, ex, p['site'], p['resource'])
            if not ok_pair:
                raise edgepolicy.PolicyError(why_pair, 403)
        listen = edgesites.free_listen_port(conn, p['site'])
        conn.execute('INSERT INTO edge_targets (resource, site, address, port, listen_port, weight, backup) VALUES (?, ?, ?, ?, ?, ?, ?)',
                     (p['resource'], p['site'], p['address'], p['port'], listen, p.get('weight', 1), int(bool(p.get('backup')))))
        ctl.audit(conn, actor, 'target-add', 'ok', p['resource'], {'site': p['site'], 'address': p['address'], 'port': p['port'],
                                                                    'listen_port': listen, 'plan': plan['id']})
        return {'listen_port': listen}
    if kind == 'target-remove':
        conn.execute('DELETE FROM edge_targets WHERE resource = ? AND site = ? AND address = ? AND port = ?',
                     (p['resource'], p['site'], p['address'], p['port']))
        ctl.audit(conn, actor, 'target-remove', 'ok', p['resource'], {'site': p['site'], 'address': p['address'], 'port': p['port'],
                                                                       'plan': plan['id']})
        return {}
    if kind == 'resource-exit':
        if 'exits' in p:
            res_sites = sorted({t['site'] for t in edgesites.targets(conn, resource=p['name'])})
            for entry in p['exits']:
                ok_res, why_res = edgepolicy.exit_may_route_resource(conn, entry['exit'], p['name'])
                if not ok_res:
                    raise edgepolicy.PolicyError(why_res, 403)
                for s in res_sites:
                    ok_pair, why_pair = edgepolicy.exit_may_route_site(conn, entry['exit'], s, p['name'])
                    if not ok_pair:
                        raise edgepolicy.PolicyError(why_pair, 403)
            resourceexits.set_exits(conn, p['name'], p['exits'])
        if 'dns_pinned' in p:
            conn.execute('UPDATE edge_resources SET dns_pinned = ? WHERE name = ?', (int(p['dns_pinned']), p['name']))
        conn.execute('UPDATE edge_resources SET updated_at = ?, updated_by = ? WHERE name = ?', (now, actor, p['name']))
        ctl.audit(conn, actor, 'resource-exit', 'ok', p['name'], {k: v for k, v in p.items() if k != 'name'} | {'plan': plan['id']})
        return {}
    if kind == 'exit-drain':
        changed = resourceexits.drain(conn, p['exit'], p['drain'])
        ctl.audit(conn, actor, 'exit-drain', 'ok', p['exit'], {'drain': p['drain'], 'resources': changed, 'plan': plan['id']})
        return {'resources': changed}
    if kind == 'failover-set':
        store.set_setting(conn, exithealth.KEY, json.dumps({**exithealth.settings(conn), **p}, sort_keys=True))
        ctl.audit(conn, actor, 'failover-set', 'ok', 'settings:failover', {**p, 'plan': plan['id']})
        return {}
    if kind in ('ban-set', 'never-ban-set'):
        store.set_setting(conn, edgeexits.BANS_KEY if kind == 'ban-set' else edgeexits.NEVER_KEY, json.dumps(p['entries'], sort_keys=True))
        ctl.audit(conn, actor, kind, 'ok', 'settings:' + ('bans' if kind == 'ban-set' else 'never_ban'),
                  {'entries': [b['address'] for b in p['entries']][:100], 'count': len(p['entries']), 'plan': plan['id']})
        return {}
    if kind == 'login-set':
        portals = edgelogin.portals(conn)
        if p['portal']:
            portals[p['exit']] = {'portal': p['portal']}
        else:
            portals.pop(p['exit'], None)
        store.set_setting(conn, edgelogin.LOGIN_KEY, json.dumps(portals, sort_keys=True))
        ctl.audit(conn, actor, 'login-set', 'ok', p['exit'], {'portal': p['portal'], 'plan': plan['id']})
        return {}
    if kind == 'alerts-set':
        if 'thresholds' in p:
            th = {**monitor.thresholds(conn), **p['thresholds']}
            store.set_setting(conn, 'alert_thresholds', json.dumps(th, sort_keys=True))
        n = {**monitor.notify_settings(conn), **{k: p[k] for k in ('webhook', 'email') if k in p}}
        store.set_setting(conn, 'alert_notify', json.dumps(n, sort_keys=True))
        ctl.audit(conn, actor, 'alerts-set', 'ok', 'settings:alerts', {'changed': sorted(p), 'plan': plan['id']})
        return {}
    if kind == 'brand-change':
        brand.set_(conn, p.get('display_name'), *(base64.b64decode(p[w]) if w in p else None for w in ('logo', 'favicon')))
        ctl.after_brand(conn)
        ctl.audit(conn, actor, 'brand-change', 'ok', 'settings:brand', {'changed': sorted(p), 'plan': plan['id']})
        return {}
    raise PlanError(f'no such kind of plan: {kind}')        # pragma: no cover - make() checks the kind
