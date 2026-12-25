"""Monitoring on the edge controller (the SF Edge design, "Logging and monitoring"): the figures the Monitoring tab shows per resource
and per node, the alerts, and the notifier that sends them.

**Alerts**, worked out again every minute by the controller's own loop (tick, run by `serve`) and on each look at the page:

    cert-expiring   an exit's certificate for a domain ends within cert_days (14); one still self-signed after a day, too
    cert-failed     an exit's last try to issue or renew a certificate failed (HTTP-01 or DNS-01), with the reason it gave
    dns-sync        a domain's records could not be written where its DNS lives (edgedns.alerts); dns-drift: they were
                    changed there by someone else, and wait for a person to choose (never overwritten silently)
    dns-signatures  an exit serves a domain's DNSSEC signatures that end within 5 days (edgedns.check_signatures): it did not
                    transfer the zone after the weekly signing (crit)
    node-silent     an exit or a site has not pulled for silent_minutes (10)
    node-public-url a node fetched its configuration at the controller's URL, not over the edge network, while the controller is on
                    it (in the last twice silent_minutes)
    tunnel-down     an exit and a site that should be peers (or the controller's link and an exit) have not had a WireGuard
                    handshake for handshake_seconds (300) as
                    either end last saw it
    waf-spike       a resource's WAF blocked at least waf_spike_min (50) requests in the last hour, and waf_spike_factor (5) times
                    its hourly average over the 24 hours before
    egress-drop     a site connector dropped something one of its targets (or the connector itself) tried to send out
    rule-unmatched  an access rule has matched nothing for 30 days (accessrules.findings, from the rule hits)
    no-login-wide   an allow-no-login rule that lets requests past the sign-in on more than one path (accessrules.findings)
    device-unseen   a remote device (edgedevices.py) has had no handshake with its exit for device_unseen_days (90), or none
                    since it was added that long ago: a lost phone or an old laptop still trusted
    mgmt-public     the controller's own page is published on the internet, by the operator's choice (STORAGEFORGE_EDGE_MGMT_PUBLIC,
                    which the deploy sets only with its "on the internet" option): a standing warning for as long as it is
    device-egress   an exit dropped traffic a remote device tried to send anywhere but the exit's client address (to the internet,
                    or to a network behind the exit): the device's own config says more than its .conf did
    exit-unhealthy  an exit is down for one or more of its resources (exithealth.py: not heard from, or its probes fail)
    exit-disputed   one prober alone says an exit is down that still reports: its records are not changed (exithealth.py)
    dns-failover    a resource's records follow its healthy exits: an exit of it is down and out of them, changed without a plan
    exits-all-down  every exit of a resource is down: its records keep the last set they had (crit)
    node-behind     an exit or a site runs an older release than the controller (as its last status says it; a node older than
                    0.6.16 says none). The controller is updated first and its nodes follow, never ahead of it (issue #20,
                    docker/update/storageforge-update): a node left behind is one that is not updated, or waits for its window
    dns-pinned-down a resource's records are pinned and hold an exit that is down

An alert is sent when it opens, again each day it stays open, and once when it clears. The thresholds, the webhook and the email
are settings an admin changes by a plan (alerts-set); the SMTP password and the webhook's token are files only the controller's
host can write (`storageforge-edge alerts secret`), never in a plan, the database or a page.

**White-label** (owner's answer 19): what is sent names no product. The title is the alert's own words, followed by the display
name when one is set, as the page's tab title is.
"""
from __future__ import annotations

import email.message
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from storageforge_index import accessrules

from . import brand, edgedevices, edgenet, edgeexits, edgevisitors, store

THRESHOLDS = {'cert_days': 14, 'silent_minutes': 10, 'handshake_seconds': 300, 'waf_spike_min': 50, 'waf_spike_factor': 5,
              'device_unseen_days': 90}
LIMITS = {'cert_days': (1, 60), 'silent_minutes': (2, 1440), 'handshake_seconds': (180, 86400), 'waf_spike_min': (1, 1_000_000),
          'waf_spike_factor': (1, 1000), 'device_unseen_days': (1, 365)}
RENOTIFY = 86400
TICK = 60
DNS_EVERY = 900
PRUNE_EVERY = 3600
SECRETS = ('smtp_password', 'webhook_token')
LEVELS = ('crit', 'warn', 'note')


class MonitorError(ValueError):
    pass


# ── the settings ────────────────────────────────────────────────────
def _setting(conn, key: str) -> dict:
    try:
        v = json.loads(store.get_setting(conn, key) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def thresholds(conn) -> dict:
    return {**THRESHOLDS, **{k: v for k, v in _setting(conn, 'alert_thresholds').items() if k in THRESHOLDS}}


def notify_settings(conn) -> dict:
    """{'webhook': url or '', 'email': {'to', 'from', 'host', 'port', 'user'}}: no secret is in it."""
    n = _setting(conn, 'alert_notify')
    e = n.get('email') or {}
    return {'webhook': n.get('webhook') or '', 'email': {k: e.get(k) or ('' if k != 'port' else 587) for k in ('to', 'from', 'host', 'port', 'user')}}


def _host_ok(host: str) -> bool:
    return bool(host) and len(host) <= 253 and all(c.isalnum() or c in '.-:[]' for c in host)


def check_settings(p: dict) -> dict:
    """What an alerts-set plan may set: thresholds within their limits, a webhook (https, or http on a private network), an email's
    addresses and SMTP server. Raises MonitorError."""
    out: dict = {}
    th = p.get('thresholds')
    if th is not None:
        if not isinstance(th, dict) or set(th) - set(THRESHOLDS):
            raise MonitorError(f'the thresholds are {", ".join(THRESHOLDS)}')
        for k, v in th.items():
            lo, hi = LIMITS[k]
            if type(v) is not int or not lo <= v <= hi:
                raise MonitorError(f'{k} is a whole number from {lo} to {hi}')
        out['thresholds'] = dict(th)
    if p.get('webhook') is not None:
        url = str(p['webhook']).strip()
        if url:
            u = urllib.parse.urlsplit(url)
            if u.scheme not in ('https', 'http') or not u.hostname or len(url) > 500 or u.username or u.password:
                raise MonitorError('the webhook is an https:// address (http:// only on a private network), with no password in it')
        out['webhook'] = url
    if p.get('email') is not None:
        e = p['email']
        if not isinstance(e, dict) or set(e) - {'to', 'from', 'host', 'port', 'user'}:
            raise MonitorError('the email has to, from, host, port and user')
        em = {}
        for k in ('to', 'from'):
            v = str(e.get(k) or '').strip()
            if v and not edgeexits.EMAIL.fullmatch(v):
                raise MonitorError(f'the email\'s {k} is an address')
            em[k] = v
        host = str(e.get('host') or '').strip()
        if host and not _host_ok(host):
            raise MonitorError('the SMTP server is a name or an address')
        em['host'] = host
        port = e.get('port') or 587
        if type(port) is not int or not 1 <= port <= 65535:
            raise MonitorError('the SMTP port is 1 to 65535')
        em['port'] = port
        user = str(e.get('user') or '').strip()
        if len(user) > 200 or any(not c.isprintable() for c in user):
            raise MonitorError('the SMTP user is at most 200 printable characters')
        em['user'] = user
        if em['to'] and not (em['from'] and em['host']):
            raise MonitorError('an email needs from and an SMTP server too')
        out['email'] = em
    if not out:
        raise MonitorError('give thresholds, a webhook or an email')
    return out


def secrets_dir(ctl) -> Path:
    return Path(ctl.path) / 'alert-secrets'


def set_secret(ctl, name: str, value: str) -> None:
    from . import keys
    if name not in SECRETS:
        raise MonitorError(f'the secrets are {", ".join(SECRETS)}')
    d = secrets_dir(ctl)
    d.mkdir(mode=0o700, exist_ok=True)
    if value:
        keys.write_private(d / f'.{name}.new', value.encode())
        (d / f'.{name}.new').replace(d / name)
    else:
        (d / name).unlink(missing_ok=True)


def _secret(ctl, name: str) -> str:
    try:
        return (secrets_dir(ctl) / name).read_text().strip()
    except OSError:
        return ''


# ── sending ─────────────────────────────────────────────────────────
def _allowed(host: str, scheme: str) -> None:
    """Alerts go to the LAN or the internet, never to this controller, link-local or multicast addresses; plain http only to a private
    address. Each address the name has is checked."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        raise MonitorError(f'{host} does not resolve') from None
    for a in {i[4][0].split('%')[0] for i in infos}:
        ip = ipaddress.ip_address(a)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise MonitorError(f'{host} ({a}) is not an allowed destination')
        if scheme == 'http' and not ip.is_private:
            raise MonitorError(f'{host} is on the internet: plain http only on a private network, use https')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):        # a redirect could point anywhere the check refuses
        return None


def post_webhook(url: str, payload: dict, token: str = '') -> None:
    u = urllib.parse.urlsplit(url)
    _allowed(u.hostname or '', u.scheme)
    ctx = ssl.create_default_context()           # OpenSSL 3.5's defaults: X25519MLKEM768 offered first
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    headers = {'Content-Type': 'application/json', 'User-Agent': 'alerts'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method='POST')
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx), urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=15) as r:
        r.read(1000)


def send_email(cfg: dict, password: str, subject: str, body: str) -> None:
    _allowed(cfg['host'], 'smtps')
    msg = email.message.EmailMessage()
    msg['Subject'], msg['From'], msg['To'] = subject, cfg['from'], cfg['to']
    msg.set_content(body)
    ctx = ssl.create_default_context()
    with smtplib.SMTP(cfg['host'], int(cfg['port'] or 587), timeout=20) as s:
        s.starttls(context=ctx)                  # never in the clear: a server without STARTTLS gets nothing
        if cfg.get('user') and password:
            s.login(cfg['user'], password)
        s.send_message(msg)


def notify(ctl, conn, alert: dict, state: str, send=None) -> list[str]:
    """One alert to the webhook and the email that are set. state: open, open (again), or cleared. send: (channel, title, message,
    payload) -> None, for tests. Returns what was sent, per channel."""
    cfg = notify_settings(conn)
    name = brand.get(conn)['display_name']
    title = ('Resolved: ' if state == 'cleared' else '') + alert['title']
    if name:
        title = f'{title} · {name}'
    payload = {'title': title, 'message': alert['text'], 'level': 'ok' if state == 'cleared' else alert['level'], 'kind': alert['kind'],
               'subject': alert['subject'], 'state': state, 'at': int(time.time())}
    out = []
    for channel in ('webhook', 'email'):
        if channel == 'webhook' and not cfg['webhook'] or channel == 'email' and not (cfg['email']['to'] and cfg['email']['host']):
            continue
        try:
            if send is not None:
                send(channel, title, alert['text'], payload)
            elif channel == 'webhook':
                post_webhook(cfg['webhook'], payload, _secret(ctl, 'webhook_token'))
            else:
                send_email(cfg['email'], _secret(ctl, 'smtp_password'), title, alert['text'])
            out.append(f'{channel}: sent')
        except urllib.error.HTTPError as exc:
            out.append(f'{channel}: the server answered HTTP {exc.code}')
        except (MonitorError, OSError, smtplib.SMTPException, ValueError) as exc:
            out.append(f'{channel}: {str(exc)[:200] if isinstance(exc, MonitorError) else "could not deliver it"}')
    return out or ['no channel is set up']


# ── the figures ─────────────────────────────────────────────────────
def _sum(conn, resource: str, since: int) -> dict:
    r = conn.execute('SELECT coalesce(sum(requests), 0), coalesce(sum(errors_4xx), 0), coalesce(sum(errors_5xx), 0), coalesce(sum(denied), 0), '
                     'coalesce(sum(waf_matches), 0), coalesce(sum(waf_blocks), 0), coalesce(sum(bytes_in), 0), coalesce(sum(bytes_out), 0) '
                     'FROM edge_traffic WHERE resource = ? AND hour >= ?', (resource, since)).fetchone()
    return dict(zip(('requests', 'errors_4xx', 'errors_5xx', 'denied', 'waf_matches', 'waf_blocks', 'bytes_in', 'bytes_out'), r))


def resources(conn, now: int | None = None) -> list[dict]:
    """Per resource: the last 24 hours and 7 days, and the last 24 hours hour by hour (requests and WAF blocks)."""
    now = int(now if now is not None else time.time())
    hour = now - now % 3600
    out = []
    from . import resourceexits
    for name, domain, protocol in conn.execute('SELECT name, domain, protocol FROM edge_resources ORDER BY name').fetchall():
        exit_ = resourceexits.primary(conn, name)
        series = {r[0]: (r[1], r[2], r[3]) for r in conn.execute(
            'SELECT hour, requests, waf_blocks, denied FROM edge_traffic WHERE resource = ? AND hour > ?', (name, hour - 24 * 3600)).fetchall()}
        out.append({'name': name, 'domain': domain, 'protocol': protocol, 'exit': exit_, 'exits': resourceexits.names_of(conn, name),
                    'day': _sum(conn, name, now - 86400),
                    'week': _sum(conn, name, now - 7 * 86400),
                    'hours': [{'hour': h, 'requests': series.get(h, (0, 0, 0))[0], 'blocks': series.get(h, (0, 0, 0))[1],
                               'denied': series.get(h, (0, 0, 0))[2]} for h in range(hour - 23 * 3600, hour + 1, 3600)]})
    return out


def resource_detail(conn, name: str, now: int | None = None, days: int = 7) -> dict | None:
    """One resource: its top clients, countries and paths, its access rules with their hits, and the WAF's last matches."""
    now = int(now if now is not None else time.time())
    res = edgeexits.resource_row(conn, name)
    if not res:
        return None
    since = now - days * 86400
    clients = edgevisitors.addresses(conn, name, since=since, limit=10)
    countries = edgevisitors.countries(conn, name, since)[:10]
    paths = [{'path': r[0], 'requests': r[1], 'errors': r[2]} for r in conn.execute(
        'SELECT path, sum(requests), sum(errors) FROM edge_paths WHERE resource = ? AND day >= ? GROUP BY path ORDER BY sum(requests) DESC LIMIT 10',
        (name, since - since % 86400)).fetchall()]
    hits = edgevisitors.rule_hits(conn, name)
    rules = []
    for i, r in enumerate(edgeexits.rules_of(conn, name), 1):
        h = hits.get(accessrules.rule_key(r)) or {}
        rules.append({'position': i, 'text': edgeexits.rule_text(r), 'action': r['action'], 'hits': h.get('hits', 0),
                      'last_hit': h.get('last_hit'), 'since': h.get('first_seen')})
    waf = [{'at': r[0], 'client': r[1], 'country': r[2] or '', 'method': r[3], 'path': r[4], 'status': r[5], 'blocked': bool(r[6]),
            'rule_id': r[7], 'message': r[8]} for r in conn.execute(
        'SELECT at, client, country, method, path, status, blocked, rule_id, message FROM edge_waf WHERE resource = ? ORDER BY waf_id DESC LIMIT 50',
        (name,)).fetchall()]
    waf_rules = [{'rule_id': r[0], 'message': r[1], 'matches': r[2], 'blocked': r[3]} for r in conn.execute(
        'SELECT rule_id, max(message), count(*), sum(blocked) FROM edge_waf WHERE resource = ? AND at >= ? GROUP BY rule_id ORDER BY count(*) DESC LIMIT 10',
        (name, since)).fetchall()]
    default = conn.execute('SELECT coalesce(sum(denied), 0) FROM edge_traffic WHERE resource = ? AND hour >= ?', (name, since)).fetchone()[0]
    return {'name': name, 'domain': res['domain'], 'protocol': res['protocol'], 'days': days, 'day': _sum(conn, name, now - 86400),
            'week': _sum(conn, name, since), 'clients': clients, 'countries': countries, 'paths': paths, 'rules': rules,
            'denied': default, 'waf': waf, 'waf_rules': waf_rules}


def _status(raw) -> dict:
    try:
        v = json.loads(raw or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def health(conn, now: int | None = None) -> list[dict]:
    """Per node: its last pull, the serial it applied and the newest made, its last status: certificates (an exit's), the age of
    each handshake by peer name, its firewall's drops and CrowdSec's bans."""
    now = int(now if now is not None else time.time())
    rows = conn.execute('SELECT name, kind, wg_public, last_pull, applied_serial, bundle_serial, state, last_ship, status_json, last_report '
                        'FROM edge_nodes ORDER BY kind, name').fetchall()
    by_key = {r[2]: r[0] for r in rows}
    devices = {(d['exit'], d['wg_public']): d['name'] for d in edgedevices.rows(conn)}
    out = []
    for name, kind, _wg, last_pull, applied, made, state, last_ship, raw, report in rows:
        st = _status(raw)
        at = st.get('at') if type(st.get('at')) is int else last_ship
        shakes = []
        for h in st.get('handshakes') or []:
            if isinstance(h, dict) and type(h.get('at')) is int:
                shakes.append({'peer': by_key.get(h.get('peer'), '(not a node)'), 'at': h['at'] or None,
                               'age': (at - h['at']) if h['at'] and at else None})
        counters = st.get('counters') if isinstance(st.get('counters'), dict) else {}
        dev = []
        for h in (st.get('devices') or [])[:edgedevices.MAX_PEERS] if kind == 'exit' else []:
            if isinstance(h, dict) and type(h.get('at')) is int and (name, h.get('peer')) in devices:
                dev.append({'device': devices[(name, h['peer'])], 'at': h['at'] or None, 'age': (at - h['at']) if h['at'] and at else None})
        release = st.get('release') if isinstance(st.get('release'), str) and RELEASE.fullmatch(st['release']) else None
        out.append({'name': name, 'kind': kind, 'state': state, 'last_pull': last_pull, 'applied': applied, 'made': made,
                    'release': release, 'behind': bool(raw) and behind(release),
                    'last_ship': last_ship, 'status_at': at, 'handshakes': shakes, 'devices': dev,
                    'certs': [c for c in st.get('certs') or [] if isinstance(c, dict)] if kind == 'exit' else [],
                    'counters': counters, 'dropped_in': (st.get('dropped_in') or [])[:10], 'dropped_out': (st.get('dropped_out') or [])[:10],
                    'bans_total': st.get('bans_total') or 0, 'geoip': st.get('geoip'),
                    'last_report': json.loads(report) if report else None})
    return out


# ── releases ────────────────────────────────────────────────────────
RELEASE = re.compile(r'[0-9]{1,5}(\.[0-9]{1,5}){2,3}')


def release_key(release: str) -> tuple[int, ...]:
    """A release as numbers that compare in order: 0.6.15 is 0.6.15.0, and 0.6.15.10 comes after 0.6.15.9."""
    parts = [int(p) for p in release.split('.')]
    return tuple(parts + [0] * (4 - len(parts)))


def controller_release() -> str:
    from storageforge_index import __version__
    return __version__


def behind(release: str | None) -> bool:
    """Whether a node that says release (None: it said none, so it is older than 0.6.16) runs an older release than this
    controller."""
    return release is None or release_key(release) < release_key(controller_release())


# ── alerts ──────────────────────────────────────────────────────────
def _alert(kind: str, subject: str, level: str, title: str, text: str) -> dict:
    return {'key': f'{kind}:{subject}', 'kind': kind, 'subject': subject, 'level': level, 'title': title, 'text': text}


def evaluate(conn, now: int | None = None) -> list[dict]:
    """Every alert that holds now."""
    now = int(now if now is not None else time.time())
    th = thresholds(conn)
    out = []
    nodes = health(conn, now)
    by_name = {n['name']: n for n in nodes}
    for n in nodes:
        if n['state'] == 'retired':
            continue
        if not n['last_pull'] or now - n['last_pull'] > th['silent_minutes'] * 60:
            seen = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(n['last_pull'])) if n['last_pull'] else 'never'
            out.append(_alert('node-silent', n['name'], 'crit', f'{n["kind"].capitalize()} {n["name"]} is not pulling',
                              f'{n["kind"].capitalize()} {n["name"]} has not asked for its configuration for over {th["silent_minutes"]} '
                              f'minutes (last: {seen}). It keeps serving what it has, but changes do not reach it.'))
        for c in n['certs']:
            if c.get('failed'):
                how = 'its DNS record (the domain\'s DNS)' if c.get('dns') else 'port 80 on the exit'
                out.append(_alert('cert-failed', f'{n["name"]}/{c.get("domain")}', 'warn',
                                  f'Certificate for {c.get("domain")} could not be issued',
                                  f'Exit {n["name"]} last tried to issue or renew the certificate for {c.get("domain")} on '
                                  f'{time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(c.get("failed_at") or 0)))} and failed: '
                                  f'{str(c["failed"])[:300]}. It tries again; until then it serves what it has. Check {how}.'))
            end = c.get('not_after')
            if type(end) is not int:
                continue
            if c.get('placeholder'):
                continue
            days = (end - now) / 86400
            if days < th['cert_days']:
                out.append(_alert('cert-expiring', f'{n["name"]}/{c.get("domain")}', 'crit' if days < 3 else 'warn',
                                  f'Certificate for {c.get("domain")} ends in {max(0, int(days))} days',
                                  f'The certificate exit {n["name"]} serves for {c.get("domain")} ends on '
                                  f'{time.strftime("%Y-%m-%d", time.gmtime(end))}. The exit renews it 30 days ahead: this one was not renewed. '
                                  f'Check that the domain points at the exit and that port 80 reaches it.'))
        if n['kind'] in ('exit', 'site') and n['behind']:
            ours = controller_release()
            out.append(_alert('node-behind', n['name'], 'warn', f'{n["kind"].capitalize()} {n["name"]} runs an older release',
                              f'{n["kind"].capitalize()} {n["name"]} runs {n["release"] or "a release older than 0.6.16"}, and the '
                              f'controller runs {ours}. Its bundles are made for the controller\'s release. Turn on its automatic '
                              f'updates (install.sh --exit --auto-update, or the site connector\'s install.sh --auto-update), or run its '
                              f'installer again (docs/edge-exit.md, "Updates").'))
        if n['kind'] == 'exit':
            eg = n['counters'].get('device_egress')
            eg = eg.get('packets') if isinstance(eg, dict) else 0
            if eg:
                out.append(_alert('device-egress', n['name'], 'note', f'Exit {n["name"]} refused traffic from remote devices',
                                  f'Exit {n["name"]} dropped {eg} packet(s) its remote devices sent somewhere other than its own client '
                                  'address since its firewall was last loaded: a device whose tunnel was set to send more than its '
                                  'configuration file said. It reaches nothing that way; the exit\'s log names the device\'s address.'))
        if n['kind'] == 'site':
            out_drops = (n['counters'].get('dropped_out') or {}).get('packets') if isinstance(n['counters'].get('dropped_out'), dict) else 0
            if out_drops:
                where = ', '.join(d.get('address', '?') for d in n['dropped_out'][:5]) or 'see the site'
                out.append(_alert('egress-drop', n['name'], 'warn', f'Site {n["name"]} refused traffic going out',
                                  f'The connector on site {n["name"]} dropped {out_drops} packet(s) going out since its firewall was last '
                                  f'loaded, to: {where}. Something there tried to reach what it was never given.'))
    network = edgenet.load(conn)
    ctl = edgenet.controller_of(network)
    if ctl:
        recent = now - 2 * th['silent_minutes'] * 60
        for name, kind, at in conn.execute('SELECT name, kind, url_pull_at FROM edge_nodes WHERE url_pull_at > ? AND kind != ? '
                                           'ORDER BY name', (recent, 'controller')).fetchall():
            out.append(_alert('node-public-url', name, 'warn', f'{kind.capitalize()} {name} still calls the controller at its URL',
                              f'{kind.capitalize()} {name} fetched its configuration at the controller\'s own address '
                              f'({time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(at))}), not over the edge network at {ctl["address"]}. '
                              'It moves there with its next bundle and keeps the URL only until a call over the edge network went '
                              'through: check its tunnel (its exit\'s endpoint, the controller\'s link, the network page).'))
    if network:
        if ctl:
            lk = edgenet.links(conn)
            for a, b in sorted(edgenet.edges(network, lk)):
                if ctl['host'] not in (a, b):
                    continue
                exit_ = b if a == ctl['host'] else a
                c, e = by_name.get(ctl['host']), by_name.get(exit_)
                if not c or not e:
                    continue
                fresh = [x for x in (c, e) if x['status_at'] and now - x['status_at'] <= th['silent_minutes'] * 60]
                if not fresh:
                    continue
                ages = [h['age'] for x, other in ((c, exit_), (e, ctl['host'])) for h in x['handshakes'] if h['peer'] == other and h['age'] is not None]
                if not ages or min(ages) > th['handshake_seconds']:
                    out.append(_alert('tunnel-down', f'{ctl["host"]}/{exit_}', 'crit', f'The controller\'s tunnel to {exit_} is down',
                                      f'The controller\'s link and exit {exit_} have had no WireGuard handshake for over '
                                      f'{th["handshake_seconds"]} seconds' + ('' if ages else ' (never, as far as their last reports say)')
                                      + ': the exit, and the sites that reach the controller through it, cannot fetch configuration. '
                                      'The controller calls the exit: check the exit\'s endpoint (or its controller endpoint) and its '
                                      'WireGuard port.'))
        for exit_, site in sorted(edgenet.links(conn)):
            e, s = by_name.get(exit_), by_name.get(site)
            if not e or not s:
                continue
            fresh = [x for x in (e, s) if x['status_at'] and now - x['status_at'] <= th['silent_minutes'] * 60]
            if not fresh:
                continue                         # both silent: node-silent says so
            ages = [h['age'] for x, other in ((e, site), (s, exit_)) for h in x['handshakes'] if h['peer'] == other and h['age'] is not None]
            if not ages or min(ages) > th['handshake_seconds']:
                out.append(_alert('tunnel-down', f'{exit_}/{site}', 'crit', f'Tunnel between {exit_} and {site} is down',
                                  f'Exit {exit_} and site {site} have had no WireGuard handshake for over {th["handshake_seconds"]} seconds'
                                  + ('' if ages else ' (never, as far as their last reports say)')
                                  + ': the resources served through this pair are not reachable there.'))
    if os.environ.get('STORAGEFORGE_EDGE_MGMT_PUBLIC') == '1':
        where = os.environ.get('STORAGEFORGE_EDGE_PUBLISHED') or 'a public address'
        out.append(_alert('mgmt-public', 'page', 'warn', 'The controller\'s page is published on the internet',
                          f'Its page and people\'s API are published on {where}, which the internet reaches, by your choice: anyone can try '
                          'the sign-in service there (a second factor stands in front). Publish it on a private address instead, and reach '
                          f'it from the LAN or from a remote device of yours as {edgedevices.private_name(edgedevices.ADMIN)}:'
                          f'{edgedevices.ADMIN_PORT}.'))
    for d in edgedevices.unseen(conn, th['device_unseen_days'], now):
        seen = d['last_handshake']
        out.append(_alert('device-unseen', d['name'], 'note', f'Device {d["name"]} not seen for {th["device_unseen_days"]} days',
                          f'Device {d["name"]} of {d["owner"]} has had no handshake with exit {d["exit"]} '
                          + (f'since {time.strftime("%Y-%m-%d", time.gmtime(seen))}' if seen else 'since it was added')
                          + '. If it is lost or no longer used, revoke it (Devices): its key still reaches what its rules allow.'))
    hour = now - now % 3600
    for (name,) in conn.execute('SELECT name FROM edge_resources ORDER BY name').fetchall():
        last = conn.execute('SELECT coalesce(sum(waf_blocks), 0) FROM edge_traffic WHERE resource = ? AND hour >= ?', (name, now - 3600)).fetchone()[0]
        before = conn.execute('SELECT coalesce(sum(waf_blocks), 0) FROM edge_traffic WHERE resource = ? AND hour >= ? AND hour < ?',
                              (name, hour - 24 * 3600, hour)).fetchone()[0] / 24
        if last >= th['waf_spike_min'] and last >= th['waf_spike_factor'] * before:
            out.append(_alert('waf-spike', name, 'warn', f'WAF block spike on {name}',
                              f'The WAF blocked {last} requests to {name} in the last hour, against {before:.1f} an hour on average over '
                              f'the day before. See the resource\'s WAF matches in the Monitoring tab.'))
        rules = edgeexits.rules_of(conn, name)
        for f in accessrules.findings(f'edge:{name}', rules, edgeexits.lists_of(conn), edgevisitors.rule_hits(conn, name), now):
            if f['code'] == 'unmatched':
                key = accessrules.rule_key(rules[f['rule'] - 1])
                out.append(_alert('rule-unmatched', f'{name}/{key}', 'note', f'Rule {f["rule"]} of {name} matched nothing for 30 days',
                                  f'{f["text"]}: {edgeexits.rule_text(rules[f["rule"] - 1])}'))
            elif f['code'] == 'no-login-wide':
                key = accessrules.rule_key(rules[f['rule'] - 1])
                out.append(_alert('no-login-wide', f'{name}/{key}', 'warn', f'Rule {f["rule"]} of {name} skips the sign-in widely',
                                  f'{f["text"]}: {edgeexits.rule_text(rules[f["rule"] - 1])}'))
    from . import edgedns, exithealth, updatelease
    for kind, subject, level, title, text in updatelease.alerts(conn, {n['name']: n['release'] for n in nodes}, now):
        out.append(_alert(kind, subject, level, title, text))
    for kind, subject, level, title, text in edgedns.alerts(conn, now):
        out.append(_alert(kind, subject, level, title, text))
    for kind, subject, level, title, text in exithealth.alerts(conn, now):
        out.append(_alert(kind, subject, level, title, text))
    return out


def sync(ctl, conn, now: int | None = None, send=None, quiet: bool = False) -> dict:
    """The alerts table brought in line with evaluate(): new ones opened and sent, open ones sent again once a day, gone ones cleared
    and sent once. quiet: nothing is sent (the page's look). Returns {opened, cleared, open}."""
    now = int(now if now is not None else time.time())
    want = {a['key']: a for a in evaluate(conn, now)}
    sends = []
    with store.tx(conn):
        have = {r[0]: {'notified_at': r[1], 'title': r[2]} for r in conn.execute(
            'SELECT key, notified_at, text FROM edge_alerts WHERE cleared_at IS NULL').fetchall()}
        opened = [k for k in want if k not in have]
        cleared = [k for k in have if k not in want]
        for k, a in want.items():
            if k in have:
                conn.execute('UPDATE edge_alerts SET last_at = ?, level = ?, text = ? WHERE key = ?', (now, a['level'], a['text'], k))
                if not quiet and (have[k]['notified_at'] or 0) < now - RENOTIFY:
                    sends.append((a, 'open'))
            else:
                conn.execute('INSERT INTO edge_alerts (key, kind, subject, level, text, first_at, last_at) VALUES (?, ?, ?, ?, ?, ?, ?) '
                             'ON CONFLICT (key) DO UPDATE SET level = excluded.level, text = excluded.text, first_at = excluded.first_at, '
                             'last_at = excluded.last_at, notified_at = NULL, cleared_at = NULL',
                             (k, a['kind'], a['subject'], a['level'], a['text'], now, now))
                ctl.audit(conn, 'system', 'alert-open', 'ok', k, {'level': a['level']})
                if not quiet:
                    sends.append((a, 'open'))
        for k in cleared:
            conn.execute('UPDATE edge_alerts SET cleared_at = ? WHERE key = ?', (now, k))
            ctl.audit(conn, 'system', 'alert-clear', 'ok', k, {})
    if not quiet:
        for k in cleared:
            row = conn.execute('SELECT kind, subject, level, text, notified_at FROM edge_alerts WHERE key = ?', (k,)).fetchone()
            if row and row[4]:
                sends.append(({'key': k, 'kind': row[0], 'subject': row[1], 'level': row[2], 'title': _title_of(row[0], row[1]),
                               'text': row[3]}, 'cleared'))
    for a, state in sends:
        said = notify(ctl, conn, a, state, send)
        if any(s.endswith(': sent') for s in said) and state == 'open':
            with store.tx(conn):
                conn.execute('UPDATE edge_alerts SET notified_at = ? WHERE key = ?', (now, a['key']))
    return {'opened': opened, 'cleared': cleared, 'open': len(want)}


def _title_of(kind: str, subject: str) -> str:
    return {'node-silent': f'{subject} is pulling again', 'cert-expiring': f'Certificate {subject} renewed',
            'tunnel-down': f'Tunnel {subject} is up', 'waf-spike': f'WAF blocks on {subject} are back to normal',
            'egress-drop': f'Site {subject}: no more refused traffic', 'rule-unmatched': f'Rule {subject} matched again or changed',
            'no-login-wide': f'Rule {subject} changed', 'device-unseen': f'Device {subject} was seen again or revoked',
            'device-egress': f'Exit {subject}: its remote devices send only what they should again',
            'node-public-url': f'{subject} calls the controller over the edge network only',
            'mgmt-public': 'The controller\'s page is no longer published on the internet',
            'update-halted': f'The rollout of {subject} is no longer halted', 'update-turn-expired': f'Exit {subject.split("/")[0]} runs the release of its update turn',
            'dns-sync': f'DNS of {subject} is updated again', 'dns-drift': f'DNS of {subject} matches what was pushed again',
            'dns-signatures': f'DNSSEC signatures of {subject} are fresh again',
            'cert-failed': f'Certificate {subject} was issued', 'node-behind': f'{subject} runs the controller\'s release',
            'exit-disputed': f'Exit {subject}: no longer said to be down by one prober alone',
            'exit-unhealthy': f'Exit {subject} is healthy again', 'dns-failover': f'The records of {subject} hold its active exits again',
            'exits-all-down': f'An exit of {subject} is healthy again', 'dns-pinned-down': f'The pinned records of {subject} hold no down exit'}.get(kind, f'{kind} {subject}')


def listing(conn, limit: int = 200) -> list[dict]:
    return [{'key': r[0], 'kind': r[1], 'subject': r[2], 'level': r[3], 'text': r[4], 'first_at': r[5], 'last_at': r[6],
             'notified_at': r[7], 'cleared_at': r[8]} for r in conn.execute(
        'SELECT key, kind, subject, level, text, first_at, last_at, notified_at, cleared_at FROM edge_alerts '
        'ORDER BY cleared_at IS NOT NULL, CASE level WHEN \'crit\' THEN 0 WHEN \'warn\' THEN 1 ELSE 2 END, last_at DESC LIMIT ?', (limit,)).fetchall()]


# ── the loop ────────────────────────────────────────────────────────
def tick(ctl, now: int | None = None, send=None) -> dict:
    """What `serve` runs every minute: the retention (once an hour), the domains' records checked and written where they live
    (every DNS_EVERY: drift found, a failed write tried again; edgedns.settle), the relay paths' hysteresis (edgepath.keep), the
    nodes' path switches into the audit log (edgepath.journal), the signed paths published again when they changed or near their
    expiry, and the alerts."""
    now = int(now if now is not None else time.time())
    out = {}
    with ctl.connect() as conn:
        last = int(store.get_setting(conn, 'last_prune') or 0)
        if now - last >= PRUNE_EVERY:
            with store.tx(conn):
                out['pruned'] = edgevisitors.prune(conn, now)
                store.set_setting(conn, 'last_prune', str(now))
        if now - int(store.get_setting(conn, 'last_dns') or 0) >= DNS_EVERY:
            from . import edgedns, publish
            store.set_setting(conn, 'last_dns', str(now))
            if edgedns.domains(conn):
                try:
                    dns = edgedns.settle(ctl, conn)
                    out['dns'] = dns
                    if dns.get('republish'):
                        publish.publish(ctl, conn, 'controller')
                    edgedns.check_signatures(conn)
                except Exception as e:      # noqa: BLE001 -- recorded on the domain by settle; the loop goes on
                    out['dns_error'] = str(e)[:200]
        try:
            from . import edgepath, publish
            out['paths'] = edgepath.keep(conn, now)
            with store.tx(conn):
                out['path_switches'] = edgepath.journal(ctl, conn, now)
            # the signed paths follow the hysteresis (a pair relayed, its primary) and are made anew before they expire: a node
            # whose files are the same gets no bundle
            if edgepath.staged(conn) and (out['paths'] or edgepath.renew_due(conn, now)):
                publish.publish(ctl, conn, 'controller', now)
        except Exception as e:              # noqa: BLE001 -- the loop goes on; a node keeps its last signed paths
            out['paths_error'] = str(e)[:200]
        out['alerts'] = sync(ctl, conn, now, send)
    return out
