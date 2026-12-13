"""Encrypted DNS for remote devices (the owner's request of 2026-12-12: "dns over https support for clients on the SF proxy and
private DNS server"). The exit's private DNS (clientdns.py: edge.internal, the internal domains, and other names passed on) is also
served as DNS over HTTPS (RFC 8484, https://<name>/dns-query) and DNS over TLS (RFC 7858, <name> on port 853), so a phone or laptop can
set it as its system's encrypted DNS: Android's Private DNS (DNS over TLS only), an Apple profile, Windows 11, systemd-resolved.

    per exit       off until a plan turns it on (dns-client-set, settings permission): on the exit's client address only (443 and 853,
                   reached through the device's tunnel), and optionally published on the exit's public address too
    the name       dns.<zone>: zone is edge.internal (the default) or a domain kept here. The exit's client DNS answers dns.<zone> and
                   <token>.dns.<zone> with its client address
    who            a device's token (auth token, the default): 160 random bits in lower-case base32, one DNS label, in the DoH path
                   (/dns-query/<token>) and as the first label of the DoT server name (<token>.dns.<zone>, as NextDNS does it, since
                   Android's Private DNS takes a host name and nothing else). Or, on the client address only, the tunnel itself
                   (auth tunnel): WireGuard ties the source address to the device's key. Published on the public address, a token
                   is always needed: a public resolver without one is an open resolver, refused by the plan, the compiler and the exit
    the token      made when a device is added on an exit whose DNS is on, or by dns-client-token (a new one replaces the old); shown
                   once with the device's setup; kept here and on the exit as SHA-256 only; gone with the device when it is revoked;
                   compared in constant time on the exit (exitdoh.py); never in a plan, the audit log or any log
    certificate    with zone a domain the exits can prove over DNS-01 (an external domain kept here, or an internal one with an
                   external domain above it): dns.<zone> and *.dns.<zone> from the ACME authority, as the other DNS-01 names
                   (edgedns.dns_certs). Otherwise the exit's own authority: a CA it makes and keeps (its key never leaves the exit),
                   name-constrained to dns.<zone>, so a device that installs it trusts it for that name and nothing else; the exit
                   sends the CA's certificate with its status, and the Apple profile carries it once the controller has checked
                   it (check_ca: that constraint, path length 0, certificate signing only, every IP address excluded) and pinned
                   it: another one after that is refused until a plan resets the pin (ca_reset)
    public records published under a domain proved over DNS-01: the controller writes dns.<zone> and *.dns.<zone> (A or AAAA)
                   to the exit's endpoint (edgedns.managed_for, labelled device-dns:<exit>), one exit per name. Nothing else
                   may be put under dns.<zone> while it is on: no resource, no record
    logging        counts per device (questions, NXDOMAIN, refused, SERVFAIL) by default, no name; with log_names, every name asked
                   too. Kept keep_days (1 to 14, 7 by default) on the exit and here. Shipped as the exit's other logs are (logship
                   kind dns). Turning log_names off deletes the names kept here
    upstream       the names the exit passes on (clientdns.py) go to its own resolver, as before; with upstream set, to those
                   servers over DNS over TLS instead, their certificates checked

What the exit gets is exit/doh.json (0600): the name, the certificate's folder and kind, auth, public, the tokens' hashes with their
devices, the devices' addresses, the logging settings and the upstream; and http/_dns.conf and stream/_dns.conf (compile_nginx).
The firewall opens tcp 853 on the client interface, and with public, to every address (443 is then open to every address too).
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import plistlib
import re
import secrets
import time
import uuid

from . import compile_nginx as cn, edgedevices, edgenet, store

KEY = 'device_dns'                    # {exit: settings}
KINDS = ('dns-client-set', 'dns-client-token')
PERMISSION = {'dns-client-set': 'settings', 'dns-client-token': 'change'}
PUBLISHES = KINDS
FILE = 'doh.json'                     # under exit/ in an exit's bundle
LABEL = 'dns'
SUFFIX = edgedevices.SUFFIX
AUTHS = ('token', 'tunnel')
TOKEN = re.compile(cn.DNS_TOKEN)
KEEP_DEFAULT, KEEP_MAX = 7, 14
MAX_UPSTREAMS = 3
DEFAULT = {'on': False, 'publish': False, 'zone': SUFFIX, 'auth': 'token', 'log_names': False, 'keep_days': KEEP_DEFAULT, 'upstream': []}
CA_FOLDER = '_dns-ca'                 # the exit's own authority for dns.<zone>, under its certs/ (exitdoh.py)
MANAGED = 'device-dns:'               # the label of the public records the controller writes (edgedns.managed_for)
CA_PINS = 'device_dns_ca'             # {exit: {name, sha256, at}}: the authority first accepted from each exit
DOMAIN = re.compile(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]')


class DnsClientError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ── tokens ──────────────────────────────────────────────────────────
def make_token() -> str:
    """160 random bits as 32 lower-case base32 characters: one DNS label, and a URL path segment."""
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').lower()


def token_hash(token: str) -> str:
    """What is kept of a token: SHA-256, hex. A token is 160 random bits, so a plain hash is enough (nothing to guess)."""
    return hashlib.sha256(token.encode('ascii')).hexdigest()


# ── settings ────────────────────────────────────────────────────────
def _all(conn) -> dict:
    try:
        v = json.loads(store.get_setting(conn, KEY) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def of(conn, exit_: str) -> dict:
    """An exit's settings, every key present (DEFAULT where none was set)."""
    return {**DEFAULT, **(_all(conn).get(exit_) or {})}


def on(conn, exit_: str) -> bool:
    return bool(of(conn, exit_)['on'])


def holds_label(conn) -> bool:
    """Whether an exit's devices' DNS is dns.edge.internal: a resource named dns would take that private name."""
    return any(v.get('on') and (v.get('zone') or SUFFIX) == SUFFIX for v in _all(conn).values() if isinstance(v, dict))


def _save(conn, exit_: str, s: dict) -> None:
    allv = _all(conn)
    allv[exit_] = {k: s[k] for k in DEFAULT}
    store.set_setting(conn, KEY, json.dumps(allv, sort_keys=True))


def service_name(zone: str) -> str:
    return f'{LABEL}.{zone}'


def cert_of(conn, zone: str) -> dict:
    """How dns.<zone> gets its certificate: {'kind': 'acme', 'txt_zone'} when the exits can prove it over DNS-01 (an external domain
    kept here, not by hand, or an internal domain with such a domain above it), else {'kind': 'private'}: the exit's own authority."""
    if zone == SUFFIX:
        return {'kind': 'private'}
    from . import edgedns
    d = edgedns.domain(conn, zone)
    if d and d['kind'] == 'external' and d['hosting'] != 'manual':
        return {'kind': 'acme', 'txt_zone': zone}
    if d and d['kind'] == 'internal':
        parent = edgedns.parent_of(conn, zone)
        if parent:
            return {'kind': 'acme', 'txt_zone': parent}
    return {'kind': 'private'}


def endpoint_of(conn, exit_: str) -> str | None:
    network = edgenet.load(conn)
    m = edgenet.member(network, exit_) if network else None
    return m.get('endpoint') if m else None


def client_address(conn, exit_: str) -> str | None:
    net = edgedevices.load(conn)
    try:
        return edgedevices.exit_address(net, exit_) if net and edgedevices.slot_of(net, exit_) else None
    except edgedevices.DeviceError:
        return None


def _upstreams(value) -> list[dict]:
    """address[:port]#name, at most MAX_UPSTREAMS: where the exit passes the names it does not answer, over DNS over TLS."""
    if value in (None, '', []):
        return []
    if isinstance(value, str):
        value = [v for v in re.split(r'[\s,]+', value) if v]
    if not isinstance(value, list) or len(value) > MAX_UPSTREAMS:
        raise DnsClientError(f'upstream is at most {MAX_UPSTREAMS} servers, each address#name (9.9.9.9#dns.quad9.net)')
    out = []
    for v in value:
        if isinstance(v, dict):
            addr, port, name = v.get('address'), v.get('port', cn.DNS_DOT_PORT), v.get('name')
        else:
            m = re.fullmatch(r'(\[[0-9a-fA-F:.]+\]|[0-9.]+)(?::([0-9]{1,5}))?#([a-z0-9.-]+)', str(v).strip().lower())
            if not m:
                raise DnsClientError(f'{str(v)[:80]!r}: an upstream is address#name, as 9.9.9.9#dns.quad9.net (port 853 unless :port is given)')
            addr, port, name = m[1].strip('[]'), int(m[2] or cn.DNS_DOT_PORT), m[3]
        try:
            addr = str(ipaddress.ip_address(str(addr)))
        except ValueError:
            raise DnsClientError(f'{str(addr)[:60]!r} is not an IP address') from None
        if type(port) is not int or not 1 <= port <= 65535 or not isinstance(name, str) or not DOMAIN.fullmatch(name):
            raise DnsClientError('an upstream has a port of 1 to 65535 and the name its certificate is for')
        out.append({'address': addr, 'port': port, 'name': name})
    return out


def check_set(conn, p: dict) -> dict:
    """What a dns-client-set plan keeps: the exit and its whole settings after the change."""
    exit_ = p.get('exit')
    if not isinstance(exit_, str) or not edgedevices.NAME.fullmatch(exit_) or \
            not conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (exit_,)).fetchone():
        raise DnsClientError('exit is an enrolled exit\'s name')
    if not edgedevices.on_exit(conn, exit_):
        raise DnsClientError(f'{exit_} has no client network yet: add a device on it first')
    before = of(conn, exit_)
    s = dict(before)
    for k in ('on', 'publish', 'log_names'):
        if k in p:
            if not isinstance(p[k], bool):
                raise DnsClientError(f'{k} is true or false')
            s[k] = p[k]
    if 'auth' in p:
        if p['auth'] not in AUTHS:
            raise DnsClientError('auth is token (a device token, always needed when published) or tunnel (the client address only)')
        s['auth'] = p['auth']
    if 'keep_days' in p:
        if type(p['keep_days']) is not int or not 1 <= p['keep_days'] <= KEEP_MAX:
            raise DnsClientError(f'keep_days is 1 to {KEEP_MAX}')
        s['keep_days'] = p['keep_days']
    if 'zone' in p:
        z = str(p['zone'] or '').lower().rstrip('.')
        if z != SUFFIX:
            from . import edgedns
            d = edgedns.domain(conn, z)
            if d is None:
                raise DnsClientError(f'{z[:80]!r} is not a domain kept here: the zone is {SUFFIX} or one of the Domains')
            if d['kind'] == 'external' and d['hosting'] == 'manual':
                raise DnsClientError(f'{z}\'s records are kept by hand, so the exits cannot prove dns.{z} over DNS-01: pick another domain')
        s['zone'] = z
    if 'upstream' in p:
        s['upstream'] = _upstreams(p['upstream'])
    reset = p.get('ca_reset', False)
    if not isinstance(reset, bool):
        raise DnsClientError('ca_reset is true or false')
    if reset and not _pins(conn).get(exit_):
        raise DnsClientError(f'{exit_} has no pinned authority to reset')
    if not s['on']:
        s['publish'] = False
    if s['publish'] and s['auth'] != 'token':
        raise DnsClientError('published on the public address without a device token, the exit would be an open resolver: refused. '
                             'Keep auth token to publish it')
    if s['publish'] and not endpoint_of(conn, exit_):
        raise DnsClientError(f'{exit_} has no public address yet (its endpoint, on the Network tab)')
    if s['on'] and s['zone'] == SUFFIX and conn.execute('SELECT 1 FROM edge_resources WHERE name = ?', (LABEL,)).fetchone():
        raise DnsClientError(f'a resource is named {LABEL}, so {service_name(SUFFIX)} is its private name already: rename it, '
                             'or keep the devices\' DNS under another internal domain (zone)')
    if s['on'] and s['zone'] != SUFFIX:
        z = s['zone']
        name = service_name(z)
        if conn.execute('SELECT 1 FROM edge_resources WHERE name = ? AND zone = ?', (LABEL, z)).fetchone():
            raise DnsClientError(f'{name} is a resource\'s name already')
        for (dom,) in conn.execute('SELECT domain FROM edge_resources').fetchall():
            if dom == name or str(dom).endswith('.' + name):
                raise DnsClientError(f'{dom} is a resource\'s domain already, under {name}')
        if s['publish'] and cert_of(conn, z)['kind'] == 'acme':
            for e, o in _all(conn).items():
                if e != exit_ and isinstance(o, dict) and o.get('on') and o.get('publish') and o.get('zone') == z:
                    raise DnsClientError(f'{name} is published by exit {e} already: its public records point at one exit')
        for rz, base in _spots(conn, z):
            for rname, rtype, managed in conn.execute('SELECT name, type, managed FROM edge_records WHERE zone = ? AND (name = ? OR name LIKE ?)',
                                                      (rz, base, f'%.{base}')).fetchall():
                if not str(managed or '').startswith(MANAGED):    # any exit's: one publisher per zone is checked above
                    raise DnsClientError(f'{rz} has a record at {rname}.{rz} ({rtype}) already: the devices\' DNS answers that name, and '
                                         'the controller writes its public records itself. Remove it first')
    if s['on']:
        held = clash(conn, exit_)
        if held:
            raise DnsClientError(f'tcp {cn.DNS_DOT_PORT} on {exit_} is resource {held}\'s, and DNS over TLS listens there: move the resource '
                                 'to another port or exit first')
    if s == before and not reset:
        raise DnsClientError('that changes nothing')
    return {'exit': exit_, **{k: s[k] for k in DEFAULT}, **({'ca_reset': True} if reset else {})}


def _spots(conn, zone: str) -> list[tuple[str, str]]:
    """Where dns.<zone>'s records would be: (the domain they are kept in, the name relative to it). The zone itself, and with an
    internal zone proved in an external one above it, that one too (where its public records go)."""
    out = [(zone, LABEL)]
    c = cert_of(conn, zone)
    if c['kind'] == 'acme' and c['txt_zone'] != zone:
        out.append((c['txt_zone'], f'{LABEL}.{zone[:-len(c["txt_zone"]) - 1]}'))
    return out


def holder(conn, fqdn: str) -> str | None:
    """The exit whose devices' DNS answers fqdn itself (dns.<zone> or a name under it), or None: a resource or a record there
    would never be reached."""
    n = str(fqdn or '').lower().rstrip('.')
    for e, o in sorted(_all(conn).items()):
        if isinstance(o, dict) and o.get('on'):
            name = service_name(o.get('zone') or SUFFIX)
            if n == name or n.endswith('.' + name):
                return e
    return None


def clash(conn, exit_: str) -> str | None:
    """A tcp resource on port 853 that this exit serves or passes on (from before 853 was the devices' DNS over TLS), or None:
    two listeners on 853 and nginx refuses the exit's whole bundle."""
    rows = conn.execute("SELECT name FROM edge_resources WHERE protocol = 'tcp' AND public_port = ? ORDER BY name", (cn.DNS_DOT_PORT,)).fetchall()
    if not rows:
        return None
    from . import edgeexits
    here = set(edgeexits.resources_on(conn, exit_)) | set(edgeexits.relayed_on(conn, edgenet.load(conn), exit_))
    return next((r[0] for r in rows if r[0] in here), None)


def public_records(conn, network) -> list[dict]:
    """The public records of the published names (edgedns.managed_for): [{'zone' (the external domain they go in), 'names', 'exit',
    'address' (its endpoint)}], for each exit with its DNS published under a domain proved over DNS-01. Android's Private DNS looks
    <token>.dns.<zone> up through the network's own DNS, so it needs them with the tunnel down."""
    out = []
    for e, o in sorted(_all(conn).items()):
        if not (isinstance(o, dict) and o.get('on') and o.get('publish')):
            continue
        zone = o.get('zone') or SUFFIX
        c = cert_of(conn, zone)
        m = edgenet.member(network, e) if network else None
        if c['kind'] == 'acme' and m and m.get('state') == 'active' and m.get('endpoint'):
            name = service_name(zone)
            out.append({'zone': c['txt_zone'], 'names': [name, f'*.{name}'], 'exit': e, 'address': m['endpoint']})
    return out


def forget(conn, exit_: str) -> None:
    """A removed exit's settings, its pinned authority, and its logged counts and names, inside the caller's transaction: nothing
    comes back if an exit is enrolled again under the name, and nothing is kept past its keep_days unpruned."""
    allv = _all(conn)
    if allv.pop(exit_, None) is not None:
        store.set_setting(conn, KEY, json.dumps(allv, sort_keys=True))
    _set_pin(conn, exit_, None)
    conn.execute('DELETE FROM edge_dns_counts WHERE exit = ?', (exit_,))
    conn.execute('DELETE FROM edge_dns_names WHERE exit = ?', (exit_,))


def text(conn, exit_: str, s: dict | None = None, ca_reset: bool = False) -> dict:
    """An exit's encrypted DNS as a plan's diff shows it, and the page."""
    s = s or of(conn, exit_)
    if not s['on']:
        return {'encrypted DNS for devices': 'off: devices use the plain DNS inside their tunnel'}
    name = service_name(s['zone'])
    addr = client_address(conn, exit_) or '(its client address)'
    tok = s['auth'] == 'token'
    c = cert_of(conn, s['zone'])
    out = {'encrypted DNS for devices': 'on',
           'DNS over HTTPS': f'https://{name}/dns-query' + ('/<the device\'s token>' if tok else ''),
           'DNS over TLS': (f'<the device\'s token>.{name}' if tok else name) + f', port {cn.DNS_DOT_PORT}',
           'who': 'a device\'s token, made per device and shown once; kept as SHA-256 only' if tok
                  else 'the devices on the client network, by their tunnel\'s address (no token)',
           'on the client address': f'{addr}: 443, and tcp {cn.DNS_DOT_PORT} which the firewall opens on the client interface',
           'on the public address': (f'{endpoint_of(conn, exit_)}: 443 and tcp {cn.DNS_DOT_PORT} to every address (the firewall opens '
                                     f'{cn.DNS_DOT_PORT}, and 443 to every address: the gate is off). Each question needs a device\'s token'
                                     if s['publish'] else 'no: nothing answers there'),
           'certificate': (f'{name} and *.{name} from the ACME authority, proved over DNS-01 in {c["txt_zone"]}' if c['kind'] == 'acme'
                           else f'the exit\'s own authority, limited to {name}: devices install it (the Apple profile carries it)'),
           'logging': (f'counts per device and every name asked, kept {s["keep_days"]} days' if s['log_names']
                       else f'counts per device only (questions, NXDOMAIN, refused), no name, kept {s["keep_days"]} days'),
           'other names': ('passed on over DNS over TLS to ' + ', '.join(f'{u["address"]}#{u["name"]}' for u in s['upstream'])
                           if s['upstream'] else 'passed on to the exit\'s own resolver, as the plain DNS does')}
    if c['kind'] == 'acme' and s['publish']:
        out['public records'] = (f'{name} and *.{name} (A or AAAA) to {endpoint_of(conn, exit_)}, in {c["txt_zone"]}: written and kept by '
                                 'the controller')
    if c['kind'] == 'private':
        if ca_reset:
            out['the exit\'s own authority'] = 'pin reset: the next one the exit reports is checked and pinned'
        elif s['zone'] != of(conn, exit_)['zone']:
            out['the exit\'s own authority'] = f'a new one for {name}, checked and pinned when first handed to a device'
        else:
            st = ca_state(conn, exit_)
            out['the exit\'s own authority'] = st['problem'] or (f'pinned, SHA-256 {st["sha256"]}' if st['sha256'] else
                                                                 'checked and pinned when first handed to a device')
    held = clash(conn, exit_)
    if held:
        out['left out'] = f'not in {exit_}\'s bundle: tcp {cn.DNS_DOT_PORT} there is resource {held}\'s. Move or remove it'
    return out


def current(conn, obj: str) -> dict | None:
    what, _, name = obj.partition(':')
    if what == 'device-dns':
        return text(conn, name)
    if what == 'dns-token':
        row = conn.execute('SELECT dns_token_at FROM edge_devices WHERE name = ?', (name,)).fetchone()
        if row is None:
            return None
        return {'token': f'made {time.strftime("%Y-%m-%d %H:%M", time.gmtime(row[0]))} UTC' if row[0] else 'none'}
    raise DnsClientError(f'no such kind of object: {what}')


# ── plans ───────────────────────────────────────────────────────────
def plan(ctl, conn, kind: str, p: dict, now: int) -> tuple[dict, list[dict], str]:
    if kind == 'dns-client-set':
        kept = check_set(conn, p)
        exit_ = kept['exit']
        s = {k: kept[k] for k in DEFAULT}
        after = text(conn, exit_, s, ca_reset=bool(kept.get('ca_reset')))
        before = text(conn, exit_)
        summary = (f'encrypted DNS for devices on exit {exit_}: '
                   + ('off' if not s['on'] else 'on' + (', published on its public address' if s['publish'] else ', client address only')))
        return kept, [{'object': f'device-dns:{exit_}', 'before': before, 'after': after}], summary
    if kind == 'dns-client-token':
        device = p.get('device')
        if not isinstance(device, str) or not edgedevices.NAME.fullmatch(device):
            raise DnsClientError('device is a device\'s name')
        d = edgedevices.get(conn, device)
        if d is None:
            raise DnsClientError(f'no device {device}', 404)
        if device in edgedevices.admin_clients(conn):
            raise DnsClientError(f'{device} is an admin client\'s device: it reaches the controller\'s page only')
        if not on(conn, d['exit']):
            raise DnsClientError(f'encrypted DNS is off on {d["exit"]}: turn it on first (dns-client-set)')
        before = current(conn, f'dns-token:{device}')
        after = {'token': 'a new one, shown once with the device\'s setup; ' + ('the old one stops working at the bundle this plan publishes'
                                                                               if before['token'] != 'none' else 'kept as SHA-256 only')}
        return {'device': device}, [{'object': f'dns-token:{device}', 'before': before, 'after': after}], \
            f'a DNS token for device {device} (exit {d["exit"]})'
    raise DnsClientError(f'no such kind of plan: {kind}')


def issue_token(conn, device: str, now: int) -> str:
    """A new token for the device, inside the caller's transaction: its hash replaces the old one's. Returns the token, for the answer
    that shows it once."""
    token = make_token()
    conn.execute('UPDATE edge_devices SET dns_token = ?, dns_token_at = ? WHERE name = ?', (token_hash(token), now, device))
    return token


def do(ctl, conn, plan_: dict, actor: str, now: int, shown: dict) -> dict:
    kind, p = plan_['kind'], plan_['params']
    if kind == 'dns-client-set':
        was = of(conn, p['exit'])
        s = {k: p[k] for k in DEFAULT}
        _save(conn, p['exit'], s)
        if p.get('ca_reset') or was['zone'] != s['zone']:
            _set_pin(conn, p['exit'], None)
        dropped = 0
        if was['log_names'] and not s['log_names']:
            dropped = conn.execute('DELETE FROM edge_dns_names WHERE exit = ?', (p['exit'],)).rowcount
        ctl.audit(conn, actor, 'dns-client-set', 'ok', f'device-dns:{p["exit"]}',
                  {**{k: s[k] for k in ('on', 'publish', 'zone', 'auth', 'log_names', 'keep_days')},
                   'upstream': [f'{u["address"]}#{u["name"]}' for u in s['upstream']], 'plan': plan_['id'],
                   **({'ca_reset': True} if p.get('ca_reset') else {}),
                   **({'names_deleted': dropped} if dropped else {})})
        return {'name': service_name(s['zone']) if s['on'] else None}
    if kind == 'dns-client-token':
        d = edgedevices.get(conn, p['device'])
        if d is None:
            raise DnsClientError(f'no device {p["device"]}')
        token = issue_token(conn, d['name'], now)
        shown['device_dns'] = setup(conn, d, token)
        # never the token: who, which device, and that its hash replaced the old one
        ctl.audit(conn, actor, 'dns-client-token', 'ok', d['name'], {'exit': d['exit'], 'kept': 'sha-256 only', 'plan': plan_['id']})
        return {'device': d['name']}
    raise DnsClientError(f'no such kind of plan: {kind}')


def on_device_added(conn, d: dict, now: int) -> dict | None:
    """When a device is added on an exit whose encrypted DNS is on: its token (auth token) and its setup, for the answer that shows
    the device's configuration once. None when it is off there."""
    s = of(conn, d['exit'])
    if not s['on']:
        return None
    token = issue_token(conn, d['name'], now) if s['auth'] == 'token' else None
    return setup(conn, d, token)


# ── what a device sets ──────────────────────────────────────────────
def _reported_ca(conn, node: str, part: str = 'device_dns') -> str | None:
    row = conn.execute('SELECT status_json FROM edge_nodes WHERE name = ?', (node,)).fetchone()
    try:
        pem = ((json.loads(row[0] or '{}') if row else {}).get(part) or {}).get('ca')
    except ValueError:
        return None
    return pem if isinstance(pem, str) and pem.startswith('-----BEGIN CERTIFICATE-----') and len(pem) < 8192 else None


def check_ca(pem: str, name: str) -> tuple[str | None, str | None]:
    """(its SHA-256, hex, None) when pem is an authority a device may trust: one self-signed CA certificate, path length 0, for
    signing certificates only, with a critical name constraint permitting name and nothing else and excluding every IPv4 and IPv6
    address. Else (None, why). The exit is internet-facing: what it reports is checked here, not taken on its word."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    if pem.count('-----BEGIN CERTIFICATE-----') != 1:
        return None, 'not one certificate'
    try:
        cert = x509.load_pem_x509_certificate(pem.encode('ascii'))
        got = []
        for cls, what in ((x509.BasicConstraints, 'basic constraints'), (x509.KeyUsage, 'key usage'), (x509.NameConstraints, 'name constraint')):
            try:
                got.append(cert.extensions.get_extension_for_class(cls))
            except x509.ExtensionNotFound:
                return None, f'it has no {what}'
    except (ValueError, UnicodeError) as exc:
        return None, f'not a certificate ({str(exc)[:80]})'
    bc, ku, nc = got
    if not (bc.critical and bc.value.ca and bc.value.path_length == 0):
        return None, 'it is not a critical CA with path length 0'
    k = ku.value
    if not (ku.critical and k.key_cert_sign) or k.digital_signature or k.key_encipherment or k.data_encipherment or k.content_commitment \
            or k.key_agreement:
        return None, 'its key usage is not certificate signing only'
    v = nc.value
    if not nc.critical or list(v.permitted_subtrees or []) != [x509.DNSName(name)]:
        return None, f'its name constraint does not permit {name} and nothing else'
    excluded = {str(e.value) for e in v.excluded_subtrees or [] if isinstance(e, x509.IPAddress)}
    if not {'0.0.0.0/0', '::/0'} <= excluded:
        return None, 'its name constraint does not exclude every IPv4 and IPv6 address'
    if cert.subject != cert.issuer:
        return None, 'it is not self-signed'
    try:
        cert.verify_directly_issued_by(cert)
    except Exception:          # noqa: BLE001 - InvalidSignature, or a key type it cannot check: refused either way
        return None, 'its signature does not verify'
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(), None


def _pins(conn, key: str = CA_PINS) -> dict:
    try:
        v = json.loads(store.get_setting(conn, key) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _set_pin(conn, node: str, pin: dict | None, key: str = CA_PINS) -> None:
    allv = _pins(conn, key)
    if pin is None:
        if allv.pop(node, None) is None:
            return
    else:
        allv[node] = pin
    store.set_setting(conn, key, json.dumps(allv, sort_keys=True))


def ca_state(conn, exit_: str, pin: bool = False) -> dict:
    """The exit's own authority as its last status gave it: {'pem': it, when a device may trust it, else None; 'problem': why not,
    or None; 'sha256': the pinned one}. The first one accepted for a name is pinned (pin: when it is about to be handed to a
    device); another one after that is refused until a plan resets the pin (dns-client-set ca_reset), as a changed authority is
    what a taken-over exit would send."""
    return pinned_ca(conn, exit_, service_name(of(conn, exit_)['zone']), pin)


def pinned_ca(conn, node: str, name: str, pin: bool = False, key: str = CA_PINS, part: str = 'device_dns', what: str = 'exit',
              reset: str = 'dns-client-set ca_reset') -> dict:
    """ca_state for any node that reports its own authority in its status (part): an exit's devices' DNS, or a site's DNS
    (sitedns.py, its pins under another key)."""
    held = _pins(conn, key).get(node)
    held = held if isinstance(held, dict) and held.get('name') == name else None
    out = {'pem': None, 'problem': None, 'sha256': held.get('sha256') if held else None}
    pem = _reported_ca(conn, node, part)
    if pem is None:
        return out
    fp, why = check_ca(pem, name)
    if fp is None:
        out['problem'] = f'the authority the {what} reported is refused: {why}'
    elif held and held.get('sha256') != fp:
        out['problem'] = (f'the {what} reported another authority (SHA-256 {fp[:16]}...) than the one pinned ({held["sha256"][:16]}...): '
                          f'refused. If the {what} was rebuilt, reset the pin ({reset})')
    else:
        out['pem'] = pem
        if not held and pin:
            _set_pin(conn, node, {'name': name, 'sha256': fp, 'at': int(time.time())}, key)
            out['sha256'] = fp
    return out


def ca_of(conn, exit_: str) -> str | None:
    """The exit's own authority's certificate (PEM), checked and matching its pin, or None."""
    return ca_state(conn, exit_)['pem']


def _internal_zones(conn) -> list[str]:
    from . import edgedns
    return sorted(d['name'] for d in edgedns.domains(conn) if d['kind'] == 'internal')


def setup(conn, d: dict, token: str | None) -> dict:
    """What a device sets, shown once when it has a token in it: the DoH URL, the DoT host name, an Apple profile, and lines for
    Android, Windows 11 and systemd-resolved, and a QR code of the DoH URL. Names no product (white-label)."""
    s = of(conn, d['exit'])
    name = service_name(s['zone'])
    addr = client_address(conn, d['exit'])
    public = endpoint_of(conn, d['exit']) if s['publish'] else None
    doh = f'https://{name}/dns-query' + (f'/{token}' if token else '')
    dot = f'{token}.{name}' if token else name
    c = cert_of(conn, s['zone'])
    st = ca_state(conn, d['exit'], pin=True) if c['kind'] == 'private' else {'pem': None, 'problem': None}
    ca = st['pem']
    # with the DNS on the client address only, a device sends only the private names there: the rest goes its usual way, so its
    # DNS keeps working when the tunnel is down. Published, it may send every name there
    split = [SUFFIX, *_internal_zones(conn)] if not s['publish'] else []
    out = {'device': d['name'], 'exit': d['exit'], 'doh_url': doh, 'dot_host': dot, 'dot_port': cn.DNS_DOT_PORT,
           'addresses': [a for a in (addr, public) if a], 'token_included': bool(token), 'published': bool(public),
           'certificate': c['kind'], 'ca_pem': ca or '', 'ca_problem': st['problem'] or '', 'split_domains': split,
           'mobileconfig': mobileconfig(d['name'], doh, [a for a in (public or addr,) if a], split, ca),
           'mobileconfig_filename': f'{d["name"][:40]}-dns.mobileconfig',
           'android': android_text(dot, bool(public), c['kind']),
           'windows': windows_text(doh, addr, public),
           'linux': linux_text(dot, addr, split, c['kind']) + (f'# {st["problem"]}: nothing to install until it is resolved\n' if st['problem'] else ''),
           'qr_svg': edgedevices.qr_svg(doh)}
    return out


def mobileconfig(device: str, doh: str, addresses: list[str], split: list[str], ca_pem: str | None) -> str:
    """An Apple configuration profile (com.apple.dnsSettings.managed, DNS over HTTPS), with the exit's own authority when its
    certificate is that one. Unsigned: a signature needs a certificate the device already trusts (an Apple-trusted code-signing one
    or an MDM's); the edge controller has none, and a self-made signature would show as "Not Verified" just the same. The person
    installing it sees what it does (Settings, Profile Downloaded) and confirms it with their passcode."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    content = []
    base = f'internal.dns.{device}'
    if ca_pem:
        der = x509.load_pem_x509_certificate(ca_pem.encode('ascii')).public_bytes(serialization.Encoding.DER)
        content.append({'PayloadType': 'com.apple.security.root', 'PayloadVersion': 1, 'PayloadIdentifier': f'{base}.ca',
                        'PayloadUUID': str(uuid.uuid5(uuid.NAMESPACE_URL, f'{base}.ca.{hashlib.sha256(der).hexdigest()}')).upper(),
                        'PayloadDisplayName': 'Encrypted DNS authority', 'PayloadCertificateFileName': 'dns-ca.cer', 'PayloadContent': der})
    settings = {'DNSProtocol': 'HTTPS', 'ServerURL': doh}
    if addresses:
        settings['ServerAddresses'] = addresses
    if split:
        settings['SupplementalMatchDomains'] = split
    content.append({'PayloadType': 'com.apple.dnsSettings.managed', 'PayloadVersion': 1, 'PayloadIdentifier': f'{base}.settings',
                    'PayloadUUID': str(uuid.uuid4()).upper(), 'PayloadDisplayName': 'Encrypted DNS', 'DNSSettings': settings})
    profile = {'PayloadType': 'Configuration', 'PayloadVersion': 1, 'PayloadIdentifier': base, 'PayloadUUID': str(uuid.uuid4()).upper(),
               'PayloadDisplayName': f'Encrypted DNS ({device})', 'PayloadRemovalDisallowed': False,
               'PayloadDescription': 'Sends this device\'s DNS questions to its exit over DNS over HTTPS.', 'PayloadContent': content}
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML, sort_keys=True).decode('utf-8')


def android_text(dot: str, published: bool, cert: str) -> str:
    lines = ['Settings > Network & internet > Private DNS > Private DNS provider hostname:', f'    {dot}']
    if not published:
        lines.append('It answers through the tunnel only: with the tunnel down, Android finds no DNS at all while this is set. Keep the '
                     'tunnel on (Always-on VPN), or leave Private DNS off: the plain DNS inside the tunnel is encrypted by WireGuard.')
    if cert == 'private':
        lines.append('Android checks Private DNS against the authorities it ships with, not one you install: with the exit\'s own '
                     'authority it fails. Give the DNS a name in one of your domains (a certificate from the ACME authority).')
    return '\n'.join(lines) + '\n'


def windows_text(doh: str, addr: str | None, public: str | None) -> str:
    servers = [a for a in (addr, public) if a]
    lines = ['# Windows 11, in an administrator PowerShell: this server\'s DNS goes over HTTPS, never in the clear']
    for a in servers:
        lines.append(f'Add-DnsClientDohServerAddress -ServerAddress {a} -DohTemplate {doh} -AllowFallbackToUdp $False -AutoUpgrade $True')
    if addr:
        lines.append(f'# the tunnel\'s DNS is {addr} already (its configuration\'s DNS line): Windows now asks it over HTTPS')
    if public:
        lines.append(f'# to use it with the tunnel down too: Settings > Network & internet > your connection > DNS server assignment > '
                     f'Manual, {public}, DNS over HTTPS On (manual template), the template above')
    return '\n'.join(lines) + '\n'


def linux_text(dot: str, addr: str | None, split: list[str], cert: str) -> str:
    """systemd-resolved: DNS over TLS to the exit for the tunnel's interface, as wg-quick PostUp lines (resolved has no DoH)."""
    doms = ' '.join(f'~{d}' for d in (split or ['.']))
    lines = ['# systemd-resolved, DNS over TLS on the tunnel\'s interface: add to the [Interface] section of the tunnel\'s .conf',
             '# (and leave out its DNS line, which would set the same server in the clear)']
    if addr:
        lines += [f'PostUp = resolvectl dns %i {addr}#{dot}', 'PostUp = resolvectl dnsovertls %i yes', f'PostUp = resolvectl domain %i {doms}']
    if cert == 'private':
        lines += ['# the exit\'s own authority, so the certificate is checked: save it as /usr/local/share/ca-certificates/dns-ca.crt',
                  '# and run update-ca-certificates (Debian, Ubuntu) or trust anchor --store dns-ca.crt (Fedora, Arch)']
    return '\n'.join(lines) + '\n'


# ── what an exit's bundle holds ─────────────────────────────────────
def acme_cert(conn, exit_: str) -> dict | None:
    """The DNS-01 certificate of this exit's encrypted DNS (edgedns.dns_certs), or None."""
    s = of(conn, exit_)
    if not s['on'] or not edgedevices.on_exit(conn, exit_):
        return None
    c = cert_of(conn, s['zone'])
    if c['kind'] != 'acme':
        return None
    name = service_name(s['zone'])
    return {'domain': name, 'names': [name, f'*.{name}'], 'zone': c['txt_zone']}


def exit_part(conn, exit_: str, clients: dict | None) -> dict | None:
    """The encrypted DNS's part of an exit's bundle, or None when it is off there (or the exit has no client network):

        {'cfg': doh.json, 'http': http/_dns.conf, 'stream': stream/_dns.conf, 'public': bool, 'domain': its certs.json entry or None}
    """
    s = of(conn, exit_)
    if not s['on'] or not clients or clash(conn, exit_):
        return None
    name = service_name(s['zone'])
    c = cert_of(conn, s['zone'])
    peers = clients['cfg']['peers']
    here = {p['name'] for p in peers}
    tokens = {h: n for n, h in conn.execute("SELECT name, dns_token FROM edge_devices WHERE exit = ? AND state = 'active' AND dns_token IS NOT NULL",
                                            (exit_,)).fetchall() if n in here}
    client = {'address': clients['cfg']['address'], 'range': clients['cfg']['range']}
    dns = {'name': name, 'cert': name, 'public': s['publish'], 'auth': s['auth']}
    cfg = {'version': 1, 'exit': exit_, 'name': name, 'cert': {'folder': name, 'kind': c['kind']}, 'auth': s['auth'], 'public': s['publish'],
           'tokens': dict(sorted(tokens.items())), 'devices': {p['address']: p['name'] for p in peers},
           'log': {'names': s['log_names'], 'keep_days': s['keep_days']}, 'upstream': s['upstream']}
    return {'cfg': cfg, 'http': cn.dns_http_conf(dns, client), 'stream': cn.dns_stream_conf(dns, client), 'public': s['publish'],
            'domain': {'domain': name, 'names': [name, f'*.{name}'], 'role': 'private', 'private': True, 'dns_ca': True}
            if c['kind'] == 'private' else None}


def config_text(cfg: dict) -> str:
    return json.dumps(cfg, indent=1, sort_keys=True) + '\n'


# ── logs: what the exits count ──────────────────────────────────────
def take_logs(conn, exit_: str, lines, now: int, kind: str = 'exit', settings: dict | None = None) -> int:
    """An exit's DNS lines (logship kind dns), inside the caller's transaction: counts per device and day; with the exit's log_names
    on, each name too. Both kept for the exit's keep_days. A site connector's the same way (kind site, its settings: sitedns.py),
    its LAN askers counted as lan and a token's client by its label."""
    s = settings or of(conn, exit_)
    n = 0
    for x in lines or []:
        if not isinstance(x, dict):
            continue
        at = x.get('at') if type(x.get('at')) is int and 0 < x['at'] <= now + 300 else now
        device = ''.join(ch for ch in str(x.get('device') or '-') if ch.isalnum() or ch == '-')[:63] or '-'
        if x.get('kind') == 'counts':
            vals = [x.get(k) if type(x.get(k)) is int and x.get(k) >= 0 else 0 for k in ('queries', 'nxdomain', 'refused', 'servfail')]
            day = at - at % 86400
            conn.execute('INSERT INTO edge_dns_counts (exit, device, day, queries, nxdomain, refused, servfail, node, kind) '
                         'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) '
                         'ON CONFLICT (exit, device, day) DO UPDATE SET queries = queries + excluded.queries, '
                         'nxdomain = nxdomain + excluded.nxdomain, refused = refused + excluded.refused, servfail = servfail + excluded.servfail',
                         (exit_, device, day, *vals, exit_, kind))
            n += 1
        elif x.get('kind') == 'name' and s['log_names']:
            name = ''.join(ch for ch in str(x.get('name') or '') if ch.isalnum() or ch in '.-_*')[:253]
            conn.execute('INSERT INTO edge_dns_names (exit, device, at, name, type, rcode, node, kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                         (exit_, device, at, name, str(x.get('type') or '')[:10], str(x.get('rcode') or '')[:10], exit_, kind))
            n += 1
    cutoff = now - s['keep_days'] * 86400
    conn.execute('DELETE FROM edge_dns_counts WHERE exit = ? AND day < ?', (exit_, cutoff - cutoff % 86400))
    conn.execute('DELETE FROM edge_dns_names WHERE exit = ? AND at < ?', (exit_, cutoff))
    return n


def counts(conn, since: int | None = None, kind: str | None = None) -> list[dict]:
    """Counts per node and device: exit is the node's name (an exit's, or with kind site a site's), node and kind say which."""
    where = [w for w, on in ((' day >= ?', bool(since)), (' kind = ?', bool(kind))) if on]
    rows = conn.execute('SELECT exit, device, sum(queries), sum(nxdomain), sum(refused), sum(servfail), coalesce(node, exit), kind FROM edge_dns_counts'
                        + (' WHERE' + ' AND'.join(where) if where else '') + ' GROUP BY exit, device ORDER BY exit, sum(queries) DESC',
                        (*((since - since % 86400,) if since else ()), *((kind,) if kind else ()))).fetchall()
    return [dict(zip(('exit', 'device', 'queries', 'nxdomain', 'refused', 'servfail', 'node', 'kind'), r)) for r in rows]


def names(conn, device: str | None = None, limit: int = 200, kind: str | None = None) -> list[dict]:
    """The names logged, newest first: kind exit (the remote devices') or site (a site's LAN, its device lan or a token's label)."""
    where = [w for w, on in ((' device = ?', bool(device)), (' kind = ?', bool(kind))) if on]
    rows = conn.execute('SELECT exit, device, at, name, type, rcode, coalesce(node, exit), kind FROM edge_dns_names'
                        + (' WHERE' + ' AND'.join(where) if where else '') + ' ORDER BY id DESC LIMIT ?',
                        (*((device,) if device else ()), *((kind,) if kind else ()), min(max(int(limit), 1), 2000))).fetchall()
    return [dict(zip(('exit', 'device', 'at', 'name', 'type', 'rcode', 'node', 'kind'), r)) for r in rows]


def zones(conn) -> list[str]:
    """What dns.<zone> may be under: edge.internal, and every domain kept here but an external one kept by hand."""
    from . import edgedns
    return [SUFFIX, *[d['name'] for d in edgedns.domains(conn) if not (d['kind'] == 'external' and d['hosting'] == 'manual')]]


def listing(conn) -> dict:
    """The Devices tab's encrypted DNS: per exit with a client network, its settings as text, and the counts."""
    net = edgedevices.load(conn)
    exits = sorted(e for e in (net or {}).get('exits', {}) if conn.execute("SELECT 1 FROM edge_nodes WHERE name = ? AND kind = 'exit'", (e,)).fetchone())
    return {'exits': [{'exit': e, **of(conn, e), 'name': service_name(of(conn, e)['zone']), 'text': text(conn, e),
                       'certificate': cert_of(conn, of(conn, e)['zone'])['kind'], 'ca': bool(ca_of(conn, e)),
                       'ca_problem': ca_state(conn, e)['problem'] or ''} for e in exits],
            'counts': counts(conn, int(time.time()) - KEEP_MAX * 86400, 'exit'), 'zones': zones(conn),
            'tokens': {r[0]: r[1] for r in conn.execute('SELECT name, dns_token_at FROM edge_devices WHERE dns_token IS NOT NULL').fetchall()}}


# ── the crypto inventory ────────────────────────────────────────────
def inventory_rows(conn, row, first: str) -> list:
    """The rows of the crypto inventory (inventory.py): always listed, saying which exits have it on."""
    try:
        settings = {e: of(conn, e) for e in _all(conn)}
    except Exception:          # noqa: BLE001 - a database from before this (migration 13): nothing on
        settings = {}
    live = sorted(e for e, s in settings.items() if s['on'])
    private = [e for e in live if cert_of(conn, settings[e]['zone'])['kind'] == 'private']
    up = [e for e in live if settings[e]['upstream']]
    where = f'Exits with it on: {", ".join(live)}. ' if live else 'No exit has it on. '
    return [
        row('device-dns-tls', 'Remote devices', 'Encrypted DNS for devices (DNS over HTTPS and over TLS)',
            f'TLS 1.2 and 1.3, {first} first, then classical', 'classical-exception',
            f'{where}DNS over HTTPS is terminated by the exit\'s nginx and DNS over TLS by the exit\'s own DNS, both offering the hybrid '
            'groups first, as the exit\'s other TLS does. Recorded exception: a device whose DNS client has no hybrid group (most phones\' '
            'system resolvers today) gets the classical fallback (X25519, P-384, P-256), or it could not use encrypted DNS at all. Inside '
            'the tunnel the question is also inside WireGuard with its preshared key. Until: the fallback goes when the devices\' '
            'resolvers offer ML-KEM.'),
        row('device-dns-tokens', 'Remote devices', 'Encrypted DNS: the devices\' tokens', 'random 160-bit tokens, kept as SHA-256, compared '
            'in constant time', 'pq',
            'Symmetric only. A token is sent inside TLS for DNS over HTTPS; for DNS over TLS it is the first label of the server name, '
            'which the TLS hello sends in the clear (there is no encrypted hello yet), so on a published exit someone on the path can read '
            'it, as with any service that works this way. Revoked with its device, or replaced by a new one.'),
        row('device-dns-ca', 'Remote devices', 'Encrypted DNS: an exit\'s own authority', 'ECDSA P-384, name-constrained to dns.<zone>',
            'classical-exception',
            (f'Exits using it: {", ".join(private)}. ' if private else 'No exit uses it. ')
            + 'Used when the DNS name is not in a domain the exits can prove over DNS-01. Made and kept on the exit, its key never leaves '
            'it; it signs that name\'s certificate only, and its name constraint limits it to that name, so a device that installs it '
            'trusts nothing else by it. Recorded exception: no phone or laptop accepts a post-quantum certificate yet.'),
        row('device-dns-upstream', 'Remote devices', 'Encrypted DNS: the exits to their upstream resolvers',
            f'DNS over TLS, {first} offered first, the server\'s certificate checked', 'classical-exception',
            (f'Exits with one: {", ".join(up)}. ' if up else 'No exit has one: other names go to the exit\'s own resolver, as before. ')
            + 'Recorded exception: the upstream resolver chooses the group, and most answer only classical ones today.'),
    ]
