"""Which key exchange a TLS connection to StorageForge used, as the proxy saw it (docs/security.md, "TLS").

The proxy (docker/nginx.conf) terminates TLS and passes what it negotiated in two headers it sets itself, whatever the client
sent: X-SF-TLS-Group ($ssl_curve) and X-SF-TLS-Protocol ($ssl_protocol). Those are believed (server.py's _FromProxy) only when all
of these hold: STORAGEFORGE_PROXY_TLS_HEADERS=1 says the proxy is one that overwrites them, as the stack's nginx does and Caddy,
Traefik or a host's own nginx do not unless told to; STORAGEFORGE_PROXY_HOST names it and the request came from it; and it is the
proxy that met the client (STORAGEFORGE_PROXY_HOPS=1), since behind a second proxy the group is that of the hop between the two.
The stack's tailscale sidecar is such a second proxy: nginx serves it on a listener of its own (8444) that sets the group to
"relayed", read here as "not known (through the tailnet)"; and a request the proxy met from this container's own address, where
the sidecar sits, is read the same way whatever listener it came in on. Anything else is "unknown", never a guess.

    headers_trusted()           whether this process believes the headers at all: the condition _FromProxy applies, from the environment
    describe(group, protocol)   {'group', 'protocol', 'kind': 'post-quantum' | 'classical' | 'unknown', 'text'} from header values
    of_request(environ, headers)  the same for one request, or UNKNOWN when the headers are not to be believed
    record_host(conn, host, info, endpoint)   the group a host's report came with, kept per host (host_tls, migration 083)
    hosts(conn) / classical_hosts(conn)       for the crypto inventory: what each host's reports travel with

nginx prints $ssl_curve as the group's name, or as 0x11ec when the OpenSSL it was built with has no NID for the group. Both forms
are read here.
"""
from __future__ import annotations

import os
import re
import time

TRUSTED = 'storageforge.tls_from_proxy'      # set in the WSGI environ by server._FromProxy when the headers may be believed
HEADER_GROUP, HEADER_PROTOCOL = 'X-SF-TLS-Group', 'X-SF-TLS-Protocol'

# The IANA code points nginx prints when OpenSSL has no name for them, and the names OpenSSL 3.5 and later give.
CODES = {'0x11ec': 'X25519MLKEM768', '0x11eb': 'SecP256r1MLKEM768', '0x11ed': 'SecP384r1MLKEM1024',
         '0x0200': 'MLKEM512', '0x0201': 'MLKEM768', '0x0202': 'MLKEM1024',
         '0x001d': 'X25519', '0x001e': 'X448', '0x0017': 'secp256r1', '0x0018': 'secp384r1', '0x0019': 'secp521r1'}
# Hybrid groups first: a flaw in the young lattice maths still leaves X25519 or the NIST curve in the way. Pure ML-KEM is
# post-quantum too, and is named as such.
POST_QUANTUM = ('X25519MLKEM768', 'SecP384r1MLKEM1024', 'SecP256r1MLKEM768', 'MLKEM1024', 'MLKEM768', 'MLKEM512')
CLASSICAL = ('X25519', 'X448', 'secp256r1', 'prime256v1', 'secp384r1', 'secp521r1', 'brainpoolP256r1', 'brainpoolP384r1',
             'brainpoolP512r1', 'brainpoolP256r1tls13', 'brainpoolP384r1tls13', 'brainpoolP512r1tls13',
             'ffdhe2048', 'ffdhe3072', 'ffdhe4096', 'ffdhe6144', 'ffdhe8192')
_NAMES = {n.lower(): n for n in POST_QUANTUM + CLASSICAL}
_GROUP = re.compile(r'[A-Za-z0-9_-]{1,40}')
_PROTOCOL = re.compile(r'TLSv1(\.[0-3])?|SSLv3')
UNKNOWN = {'group': None, 'protocol': None, 'kind': 'unknown', 'text': 'not known (not through the proxy)'}
RELAYED = 'relayed'         # what nginx's listener for the tailscale sidecar sets: the group it saw is the sidecar's, not the client's
RELAYED_HERE = 'relayed-here'   # TRUSTED's value for a request the proxy met from this container itself (server._FromProxy._from_here)


def headers_trusted(tls_headers=None, proxy_host=None, hops=None) -> bool:
    """Whether the TLS headers can be believed at all, from what server.serve reads (each value left out comes from the environment):
    STORAGEFORGE_PROXY_TLS_HEADERS on, STORAGEFORGE_PROXY_HOST set, and STORAGEFORGE_PROXY_HOPS=1. server._FromProxy applies exactly
    this to each request from the proxy, and the crypto inventory asks it too, so the web path and the command line never disagree
    about whether an empty list of classical hosts means anything."""
    if tls_headers is None:
        tls_headers = os.environ.get('STORAGEFORGE_PROXY_TLS_HEADERS', '0').lower() in ('1', 'true', 'yes')
    if proxy_host is None:
        proxy_host = os.environ.get('STORAGEFORGE_PROXY_HOST', '')
    if hops is None:
        try:
            hops = int(os.environ.get('STORAGEFORGE_PROXY_HOPS', '0'))
        except ValueError:
            hops = 0
    return bool(tls_headers) and bool(proxy_host) and hops == 1


def group_name(value) -> str | None:
    """The canonical name of a group as nginx printed it, or None when the value is not one a group could be."""
    v = str(value or '').strip()
    if not _GROUP.fullmatch(v):
        return None
    if v.lower() in CODES:
        return CODES[v.lower()]
    return _NAMES.get(v.lower(), v)


def kind_of(group: str | None) -> str:
    if group in POST_QUANTUM:
        return 'post-quantum'
    if group in CLASSICAL:
        return 'classical'
    return 'unknown'


def describe(group, protocol) -> dict:
    """What the proxy said about one connection. A value that is not the shape a group or a protocol has is dropped, so nothing a
    client managed to put there reaches a page or the audit log."""
    proto = str(protocol or '').strip()
    proto = proto if _PROTOCOL.fullmatch(proto) else None
    if str(group or '').strip().lower() == RELAYED:
        return dict(UNKNOWN, text='not known (through the tailnet)')
    name = group_name(group)
    kind = kind_of(name)
    if name is None and proto is None:
        return dict(UNKNOWN, text='not known (the proxy did not say)')
    what = {'post-quantum': f'{name} (post-quantum)', 'classical': f'{name} (classical: no post-quantum key exchange)'}.get(
        kind, f'{name} (not a group the controller knows)' if name else 'an unnamed group')
    return {'group': name, 'protocol': proto, 'kind': kind, 'text': f'{proto or "TLS"}, {what}'}


def of_request(environ, headers) -> dict:
    """The TLS of the request in hand. Without the mark _FromProxy sets, the headers came from whoever reached the app directly
    and are ignored."""
    mark = environ.get(TRUSTED)
    if not mark:
        return dict(UNKNOWN)
    if mark == RELAYED_HERE:
        # the proxy met this container itself, as it meets the tailscale sidecar that shares its network: the group it saw is that
        # relay's own connection's
        return dict(UNKNOWN, text='not known (relayed from this server\'s own address, as through the tailnet)')
    return describe(headers.get(HEADER_GROUP), headers.get(HEADER_PROTOCOL))


# ── per host: what its reports travel with ──────────────────────────
ENDPOINTS = ('jobs', 'scheduler', 'security')


def record_host(conn, host: str, info: dict, endpoint: str) -> None:
    """The group a report from this host came with, replacing the one before. A report that did not come through the proxy
    (info is UNKNOWN) changes nothing: the last one known stays, with its time. Never fails the report: it is a record."""
    if not host or endpoint not in ENDPOINTS or info.get('kind') == 'unknown' and not info.get('group'):
        return
    try:
        conn.execute("""INSERT INTO host_tls (host, tls_group, tls_protocol, kind, endpoint, seen_at) VALUES (:h, :g, :p, :k, :e, :t)
                        ON CONFLICT (host) DO UPDATE SET tls_group = excluded.tls_group, tls_protocol = excluded.tls_protocol,
                        kind = excluded.kind, endpoint = excluded.endpoint, seen_at = excluded.seen_at""",
                     {'h': str(host)[:253], 'g': info.get('group'), 'p': info.get('protocol'), 'k': info['kind'], 'e': endpoint, 't': int(time.time())})
    except Exception:
        from . import errlog
        errlog.trace()


def hosts(conn) -> list[dict]:
    """Every host a report has come from through the proxy: {'host', 'group', 'protocol', 'kind', 'endpoint', 'seen_at'}."""
    return [dict(r) for r in conn.dicts('SELECT host, tls_group AS "group", tls_protocol AS protocol, kind, endpoint, seen_at '
                                        'FROM host_tls ORDER BY host')]


def classical_hosts(conn) -> list[dict]:
    """Hosts whose last report travelled with a classical key exchange: their curl has no hybrid group (OpenSSL older than 3.5)."""
    return [h for h in hosts(conn) if h['kind'] == 'classical']
