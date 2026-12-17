"""The hidden primary: PowerDNS Authoritative beside the edge controller (the compose file's dns service), never public. It holds
every zone whose DNS is delegated to the exits, and the internal zones, and the controller drives it through its HTTP API. The exits'
secondaries (exitdns.py) transfer the delegated zones from it over the edge network, with TSIG, when it NOTIFYs them.

Where it runs: in the controller's link's network namespace (network_mode: service:link), so it is on the edge network at the
controller's address there without being reachable from anywhere else the link does not let in (link.py's table):

    5300 udp and tcp   DNS: the exits' secondaries (SOA queries and zone transfers) over the edge network, the compose network, and
                       the LAN when STORAGEFORGE_EDGE_DNS_BIND publishes it (internal zones for the LAN's resolver: answered only to
                       private networks, as the management page)
    8081 tcp           its HTTP API, on 127.0.0.1 only: the link passes it on over TLS 1.3 (hybrid groups first) at link:8082, so
                       the API key never crosses the compose network in the clear. The certificate is one the controller makes for
                       it in the volume it shares with the link (dns-api.crt and .key, 0640, the link's group), and pins
    out                NOTIFY to the exits, on the edge network only

Its configuration is written by the controller at init into the dns volume (STORAGEFORGE_EDGE_DNS_DIR, /dns): conf/pdns.conf with a
random API key (0640, the volume's group), and it keeps its own SQLite database in db/. It phones home for nothing: no security
poll, no version string. PowerDNS is the upstream image pinned by digest (Wolfi does not package PowerDNS Authoritative, checked
2026-12-12: only the recursor): a recorded supply-chain exception, as CrowdSec and Authelia are.
"""
from __future__ import annotations

import os
import secrets
import time
from pathlib import Path

from . import dnsproviders, tls

IMAGE = 'docker.io/powerdns/pdns-auth-50:5.0.10@sha256:cdfeac364469d41adc908e20c605a544e97ed9bf1401735705671fc9456a29c7'
DNS_PORT = 5300
API_PORT = 8081            # on 127.0.0.1 in the link's namespace
API_TLS_PORT = 8082        # the link's TLS in front of it
DEFAULT_API = f'https://link:{API_TLS_PORT}'
SOA = 'ns1.{zone}. hostmaster.{zone}. 0 10800 3600 604800 3600'
# default-soa-content: the SOA of a zone made without one. PowerDNS puts the zone's name for @; its own default names
# a.misconfigured.dns.server.invalid. The controller writes the SOA itself as well (soa()), and puts right a zone made before this
SOA_CONTENT = 'ns1.@ hostmaster.@ 0 10800 3600 604800 3600'
SOA_TTL = 3600
# SOA-EDIT of a zone the exits serve. PowerDNS signs as it answers, with signatures good for three weeks, made anew each Thursday, and
# the exits transfer a zone again only when its serial goes up: without this a zone nobody changes is served with its old signatures
# until they expire. INCEPTION-INCREMENT serves YYYYMMDD01 of that Thursday when the zone's own serial is older, the zone's own
# serial + 1 when it is of that day or the two after it, and else the zone's own, so it goes up with each signing and each change and
# never back (tried on PowerDNS 5.0.10 with its clock moved). INCEPTION-EPOCH does nothing here: the serials are dates (2026121601),
# which are above any epoch time (1797379200).
SOA_EDIT = 'INCEPTION-INCREMENT'
API_CERT, API_KEY = 'dns-api.crt', 'dns-api.key'


def link_dir() -> Path | None:
    """The volume the controller shares with its link (where the link's token is written), or None."""
    tok = os.environ.get('STORAGEFORGE_EDGE_LINK_TOKEN_FILE')
    return Path(tok).parent if tok and Path(tok).parent.is_dir() else None


def folder(data: Path) -> Path:
    return Path(os.environ.get('STORAGEFORGE_EDGE_DNS_DIR') or (Path(data) / 'dns'))


PRIVATE = '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fd00::/8'


def config_text(api_key: str, notify_to: str | None = None) -> str:
    """pdns.conf. notify_to: where NOTIFY may go (each zone's ALSO-NOTIFY names the exits' edge network addresses and the external
    secondary): private ranges only by default, so it never notifies the exits' public addresses that the NS records name."""
    return '\n'.join([
        '# the hidden primary, written by the edge controller: never public, driven through its API',
        'launch=gsqlite3', 'gsqlite3-database=/dns/db/pdns.sqlite3', 'gsqlite3-dnssec=yes',
        f'local-address=0.0.0.0:{DNS_PORT}, [::]:{DNS_PORT}',
        'primary=yes', 'secondary=no', 'dnsupdate=no',
        'api=yes', f'api-key={api_key}', 'webserver=yes', 'webserver-address=127.0.0.1', f'webserver-port={API_PORT}',
        'webserver-allow-from=127.0.0.0/8,::1/128',
        'default-api-rectify=yes', 'default-ttl=3600',  # SOA-EDIT-API and SOA-EDIT are each zone's, set by the controller
        f'default-soa-content={SOA_CONTENT}',
        # transfers only with a zone's TSIG key or from the addresses its ALLOW-AXFR-FROM names; NOTIFY only to its ALSO-NOTIFY
        'allow-axfr-ips=', 'disable-axfr=no', f'only-notify={notify_to or PRIVATE}',
        'outgoing-axfr-expand-alias=yes', 'expand-alias=yes', 'resolver=127.0.0.11',
        'security-poll-suffix=', 'version-string=anonymous', 'server-id=disabled',
        'log-dns-queries=no', 'query-logging=no', 'loglevel=4', '']) + '\n'


def soa(zone: str, serial: int) -> str:
    """The SOA the hidden primary gives a zone: ns1.<zone> its primary name, hostmaster.<zone> its mailbox."""
    return SOA.format(zone=zone).replace(' 0 ', f' {serial} ', 1)


def soa_ok(zone: str, content: str) -> bool:
    """Whether a zone's SOA names ns1.<zone> as its primary (PowerDNS's default, a.misconfigured.dns.server.invalid, does not)."""
    parts = str(content or '').split()
    return bool(parts) and parts[0].lower().rstrip('.') == f'ns1.{zone}'


def next_serial(have: int | None, now: float | None = None) -> int:
    """A serial after have (RFC 1982 arithmetic): today's YYYYMMDD01 when that is after it, else have + 1. The exits' secondaries
    transfer the zone again only when its serial goes up."""
    today = int(time.strftime('%Y%m%d', time.gmtime(now))) * 100 + 1
    if have is None:
        return today
    have %= 2 ** 32
    return today if 0 < (today - have) % 2 ** 32 < 2 ** 31 else (have + 1) % 2 ** 32


def write_config(data: Path, notify_to: str | None = None) -> Path | None:
    """conf/pdns.conf and conf/api.key in the dns folder (STORAGEFORGE_EDGE_DNS_DIR, the dns volume), the key made once. None when
    there is no dns folder: a controller with no hidden primary."""
    if not os.environ.get('STORAGEFORGE_EDGE_DNS_DIR'):
        return None                       # no dns volume: a controller without a hidden primary (its domains are at providers)
    base = folder(data)
    if not base.exists():
        return None
    conf = base / 'conf'
    conf.mkdir(mode=0o750, parents=True, exist_ok=True)
    (base / 'db').mkdir(mode=0o750, parents=True, exist_ok=True)
    keyfile = conf / 'api.key'
    if keyfile.exists():
        key = keyfile.read_text().strip()
    else:
        key = secrets.token_urlsafe(32)
        fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(key + '\n')
    ld = link_dir()
    if ld is not None and not (ld / API_CERT).exists():
        tls.make_self_signed(ld, ['link', 'localhost'], cert_name=API_CERT, key_name=API_KEY)
        for n in (API_CERT, API_KEY):
            os.chmod(ld / n, 0o640)          # the link's nginx (root, in the volume's group, no other right) reads them
    text = config_text(key, notify_to)
    path = conf / 'pdns.conf'
    if not path.exists() or path.read_text() != text:
        tmp = conf / '.pdns.conf.new'
        tmp.write_text(text)
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    return path


def api_key(data: Path) -> str | None:
    try:
        return (folder(data) / 'conf' / 'api.key').read_text().strip() or None
    except OSError:
        return None


def primary(ctl, send=None) -> dnsproviders.PowerDNS | None:
    """The hidden primary's API, or None when this controller has none (no dns folder, no key). STORAGEFORGE_EDGE_DNS_API says where
    (default https://link:8082, trusted by the internal certificate alone)."""
    key = api_key(ctl.path)
    if not key:
        return None
    url = os.environ.get('STORAGEFORGE_EDGE_DNS_API') or DEFAULT_API
    opts = {'url': url}
    ld = link_dir()
    if url.startswith('https://') and ld is not None:
        opts['cafile'] = str(ld / API_CERT)          # pinned: this certificate and no other
        opts['pinned'] = '1'
    return dnsproviders.PowerDNS(opts, {'api_key': key}, send)
