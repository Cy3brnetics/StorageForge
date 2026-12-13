"""The exit's DNS for its remote devices (edgedevices.py): a small resolver on the exit's client address, port 53, UDP and TCP.

    <resource>.edge.internal   answered here, A, with the exit's client address (where its nginx serves the private resources);
                               another type gets an empty answer, a name under edge.internal the exit does not serve gets NXDOMAIN
    a name in an internal domain   (home.example.com: edgedns.py, the exit's internal.json) answered here from that domain's records,
                               authoritatively (dnspython builds the answer); a name it does not have gets NXDOMAIN, never the
                               internet's answer
    any other name             passed to the exit's own resolver (/etc/resolv.conf) and its answer passed back as it came
    dns.<zone>, <token>.dns.<zone>   the name of the devices' encrypted DNS (devicedns.py, exitdoh.py) when it is on: A, the exit's
                               client address

With upstream servers set for the encrypted DNS (doh.json), other names go to them over DNS over TLS (forward_tls), their
certificates checked, instead of to the exit's resolver in the clear.

Why other names are passed on: the WireGuard apps send every DNS question to the tunnel's DNS server when one is set, so a phone
whose tunnel names this one asks it for everything. The exit forwards only those questions: no other traffic of a device leaves
it (its firewall drops and logs the rest). Only the client network's addresses are answered; nothing here is cached or logged
(a site connector counts its LAN's questions through counted: site.py).

edge.internal is Python's standard library only; the internal domains' answers are dnspython's, from the records the controller sent.
"""
from __future__ import annotations

import ipaddress
import os
import random
import socket
import struct
import threading
import time

SUFFIX = 'edge.internal'
TYPE_A, CLASS_IN = 1, 1
NOERROR, SERVFAIL, NXDOMAIN, REFUSED = 0, 2, 3, 5
TTL = 60
MAX_FORWARDS = 64                    # questions passed on at once; past that, SERVFAIL until one returns
MAX_TCP = 32                         # TCP connections served at once; past that one is closed as it comes
MAX_PER_CONNECTION = 1000            # questions on one TCP connection
CONNECTION_SECONDS = 120             # and how long it may stay open, however busy
FORWARD_TIMEOUT = 3.0
UPSTREAM_PORT = 53


def port() -> int:
    return int(os.environ.get('STORAGEFORGE_EDGE_EXIT_DNS_PORT') or 53)


def upstreams(path: str = '/etc/resolv.conf') -> list[str]:
    out = []
    try:
        for line in open(path, encoding='utf-8', errors='replace'):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == 'nameserver':
                try:
                    out.append(str(ipaddress.ip_address(parts[1].split('%')[0])))
                except ValueError:
                    pass
    except OSError:
        pass
    return out or ['127.0.0.11']


class Question:
    def __init__(self, ident: int, flags: int, name: str, qtype: int, qclass: int, raw_question: bytes):
        self.ident, self.flags, self.name, self.qtype, self.qclass, self.raw_question = ident, flags, name, qtype, qclass, raw_question


def parse(packet: bytes) -> Question | None:
    """The one question of a query, or None for anything that is not one (a response, more than one question, a pointer)."""
    if len(packet) < 12:
        return None
    ident, flags, qd, an, ns, _ar = struct.unpack('!6H', packet[:12])
    if flags & 0x8000 or (flags >> 11) & 0xF != 0 or qd != 1 or an or ns:
        return None
    i, labels = 12, []
    while True:
        if i >= len(packet):
            return None
        n = packet[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(packet):
            return None
        labels.append(packet[i + 1:i + 1 + n].decode('ascii', 'replace').lower())
        i += 1 + n
        if i > 12 + 255:
            return None
    if i + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack('!HH', packet[i:i + 4])
    return Question(ident, flags, '.'.join(labels), qtype, qclass, packet[12:i + 4])


def ours(name: str) -> bool:
    return name == SUFFIX or name.endswith('.' + SUFFIX)


def answer(q: Question, names: dict[str, str]) -> bytes:
    """The reply for a name under edge.internal: authoritative, A from names, NXDOMAIN for a name not there."""
    addr = names.get(q.name)
    rcode = NOERROR if addr or q.name == SUFFIX else NXDOMAIN
    records = b''
    count = 0
    if addr and q.qtype == TYPE_A and q.qclass == CLASS_IN:
        records = b'\xc0\x0c' + struct.pack('!HHIH', TYPE_A, CLASS_IN, TTL, 4) + socket.inet_aton(addr)
        count = 1
    flags = 0x8000 | 0x0400 | (q.flags & 0x0100) | 0x0080 | rcode       # QR, AA, RD as asked, RA
    return struct.pack('!6H', q.ident, flags, 1, count, 0, 0) + q.raw_question + records


def zone_of(name: str, zones: dict) -> str | None:
    best = None
    for z in zones:
        if (name == z or name.endswith('.' + z)) and (best is None or len(z) > len(best)):
            best = z
    return best


def answer_zone(packet: bytes, zone: str, rrsets: list[dict]) -> bytes | None:
    """The authoritative reply for a name in an internal domain: its rrset of the type asked, a CNAME followed inside the zone, NODATA
    for a name with other types, NXDOMAIN for a name it does not have."""
    import dns.flags
    import dns.message
    import dns.name
    import dns.rcode
    import dns.rdataclass
    import dns.rdatatype
    import dns.rrset
    try:
        query = dns.message.from_wire(packet)
    except Exception:                                       # noqa: BLE001 - dnspython raises many kinds for a bad packet
        return None
    resp = dns.message.make_response(query)
    resp.flags |= dns.flags.AA | dns.flags.RA
    q = query.question[0]
    by = {}
    for rr in rrsets:
        by.setdefault(_abs(rr['name'], zone), {})[rr['type']] = rr
    name = q.name.to_text().lower()
    want = dns.rdatatype.to_text(q.rdtype)
    seen = 0
    while seen < 8:
        seen += 1
        here = by.get(name)
        if here is None:
            if seen == 1:
                resp.set_rcode(dns.rcode.NXDOMAIN)
            break
        if want in here or want == 'ANY':
            for t, rr in here.items():
                if want in (t, 'ANY'):
                    resp.answer.append(dns.rrset.from_text_list(name, rr['ttl'], 'IN', t, rr['values']))
            break
        if 'CNAME' in here:
            rr = here['CNAME']
            resp.answer.append(dns.rrset.from_text_list(name, rr['ttl'], 'IN', 'CNAME', rr['values']))
            name = rr['values'][0].lower()
            if not (name.rstrip('.') == zone or name.rstrip('.').endswith('.' + zone)):
                break
            continue
        break
    return resp.to_wire()


def _abs(name: str, zone: str) -> str:
    return (zone + '.') if name == '@' else f'{name}.{zone}.'


def under(name: str, service: str | None) -> bool:
    return bool(service) and (name == service or name.endswith('.' + service))


def answer_service(q: Question, address: str) -> bytes:
    """The reply for the encrypted DNS's own name (and a token's label under it): A, the exit's client address."""
    return answer(q, {q.name: address})


def failure(q: Question, rcode: int) -> bytes:
    flags = 0x8000 | (q.flags & 0x0100) | 0x0080 | rcode
    return struct.pack('!6H', q.ident, flags, 1, 0, 0, 0) + q.raw_question


def forward(packet: bytes, servers: list[str], timeout: float = FORWARD_TIMEOUT) -> bytes | None:
    """The upstream's reply to packet, as it came (its id checked against a fresh one of ours), or None. A truncated reply (TC) is
    asked again over TCP, so a DoH, DoT or TCP client, which never retries, gets the whole answer; a UDP client gets it cut to its
    size by fit()."""
    ident = random.randrange(65536)
    asked = struct.pack('!H', ident) + packet[2:]
    for server in servers:
        fam = socket.AF_INET6 if ':' in server else socket.AF_INET
        data = None
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            try:
                s.sendto(asked, (server, UPSTREAM_PORT))
                while True:
                    got, src = s.recvfrom(65535)
                    if src[0] == server and len(got) >= 12 and got[:2] == asked[:2]:
                        data = got
                        break
            except OSError:
                continue
        if data[2] & 0x02:
            data = _forward_tcp(asked, server, fam, timeout)
            if data is None:
                continue
        return packet[:2] + data[2:]
    return None


def _forward_tcp(asked: bytes, server: str, fam: int, timeout: float) -> bytes | None:
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((server, UPSTREAM_PORT))
            s.sendall(struct.pack('!H', len(asked)) + asked)
            head = _read(s, 2)
            data = _read(s, struct.unpack('!H', head)[0]) if head else b''
    except (OSError, struct.error):
        return None
    return data if len(data) >= 12 and data[:2] == asked[:2] else None


def udp_limit(packet: bytes) -> int:
    """The largest reply the asker takes over UDP: its EDNS buffer (RFC 6891), 512 without one."""
    q = parse(packet)
    if q is None:
        return 512
    ar = struct.unpack('!H', packet[10:12])[0]
    i = 12 + len(q.raw_question)
    for _ in range(ar):
        while i < len(packet):                    # the owner name: labels, or a pointer that ends it
            n = packet[i]
            if n & 0xC0:
                i += 2
                break
            i += 1 + n
            if n == 0:
                break
        if i + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack('!HHIH', packet[i:i + 10])
        if rtype == 41:
            return max(512, rclass)
        i += 10 + rdlen
    return 512


def fit(packet: bytes, data: bytes | None) -> bytes | None:
    """data cut for a UDP asker: past its limit, the header and question alone with TC set, so it asks again over TCP."""
    if not data or len(data) <= udp_limit(packet):
        return data
    q = parse(packet)
    if q is None or len(data) < 12:
        return None
    flags = struct.unpack('!H', data[2:4])[0] | 0x0200
    return struct.pack('!6H', q.ident, flags, 1, 0, 0, 0) + q.raw_question


def forward_tls(packet: bytes, servers: list[dict], timeout: float = FORWARD_TIMEOUT) -> bytes | None:
    """The reply of the first upstream that answers over DNS over TLS (RFC 7858): servers [{'address', 'port', 'name'}], each
    certificate checked against name with the system's authorities, hybrid groups offered first where this Python can set them."""
    import ssl
    from . import tls
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    setter = getattr(ctx, 'set_groups', None)
    if callable(setter):
        try:
            setter(tls.SERVER_GROUPS)
        except (ssl.SSLError, ValueError):
            pass                          # an OpenSSL without the hybrids keeps its own list
    ident = random.randrange(65536)
    asked = struct.pack('!H', ident) + packet[2:]
    for sv in servers:
        try:
            with socket.create_connection((sv['address'], int(sv.get('port') or 853)), timeout=timeout) as raw, \
                    ctx.wrap_socket(raw, server_hostname=sv['name']) as s:
                s.settimeout(timeout)
                s.sendall(struct.pack('!H', len(asked)) + asked)
                head = _read(s, 2)
                data = _read(s, struct.unpack('!H', head)[0]) if head else b''
                if len(data) >= 12 and data[:2] == asked[:2]:
                    return packet[:2] + data[2:]
        except (OSError, ssl.SSLError, struct.error, ValueError):
            continue
    return None


class Resolver:
    """The resolver on (address, port), for the client network range: names is the map it answers. sync() moves it when the
    address changes and stops it when there is none.

    A site connector's (sitedns.py) is the same resolver for its LAN: cfg has ranges (several LAN networks) in place of range, it
    binds where the container listens and answers its service name with the LAN address it is published on (service_address), and
    with plain off, a name it does not hold goes over DNS over TLS or nowhere (SERVFAIL), never in the clear; with fallback_plain,
    one the upstreams over TLS did not answer goes to the connector's own resolver in the clear.

    Bounded: at most max_tcp connections and max_forwards questions passed on at once, a connection closed after MAX_PER_CONNECTION
    questions or CONNECTION_SECONDS; when no thread can be had, that question or connection is dropped and the loop goes on.
    counted, when set, is called with (question, answer) for each one answered (a site counts its LAN's plain DNS)."""

    def __init__(self, servers: list[str] | None = None, plain: bool = True, max_tcp: int = MAX_TCP, max_forwards: int = MAX_FORWARDS):
        self.servers = servers
        self.plain = plain                               # other names to the resolv.conf servers in the clear when no upstream is set
        self.fallback_plain = False                      # and when the upstreams over TLS gave no answer
        self.counted = None
        self.service_address: str | None = None          # what the service name answers, when not the address it binds
        self.ranges: list = []                           # a site's LAN ranges; an exit has its one range
        self.names: dict[str, str] = {}
        self.zones: dict[str, list[dict]] = {}          # the internal domains' records (exitdns.parse_internal)
        self.service: str | None = None                  # dns.<zone> of the encrypted DNS, when it is on (exitdoh.py)
        self.tls_upstreams: list[dict] = []              # where other names go over DNS over TLS, when set
        self.address: str | None = None
        self.range = None
        self.socks: list[socket.socket] = []
        self.slots = threading.BoundedSemaphore(max_forwards)
        self.udp_slots = threading.BoundedSemaphore(max_forwards)     # a thread each, for questions passed on from UDP
        self.tcp_slots = threading.BoundedSemaphore(max_tcp)
        self.stopping = threading.Event()

    def sync(self, cfg: dict | None, bind_port: int | None = None) -> str | None:
        """cfg: the clients.json in use (or None). Returns what changed, for the log, or None."""
        if not cfg:
            if self.address:
                self.stop()
                return 'the devices\' DNS stopped: no client network here'
            return None
        self.names = {k.lower(): v for k, v in cfg['names'].items()}
        self.ranges = [ipaddress.ip_network(r) for r in cfg.get('ranges') or []]
        self.range = ipaddress.ip_network(cfg['range']) if 'range' in cfg else None
        if cfg['address'] == self.address and self.socks:
            return None
        self.stop()
        bind_port = bind_port or port()
        try:
            self.start(cfg['address'], bind_port)
        except OSError as exc:
            self.stop()
            return f'the devices\' DNS could not listen on {cfg["address"]}:{bind_port} yet: {exc}'
        return f'the devices\' DNS answers on {cfg["address"]}:{bind_port}'

    def start(self, address: str, bind_port: int) -> None:
        self.stopping.clear()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind((address, bind_port))
        self.socks.append(u)
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind((address, bind_port))
        t.listen(32)
        self.socks.append(t)
        self.address = address
        threading.Thread(target=self._udp, args=(u,), daemon=True, name='client-dns-udp').start()
        threading.Thread(target=self._tcp, args=(t,), daemon=True, name='client-dns-tcp').start()

    def stop(self) -> None:
        self.stopping.set()
        for s in self.socks:
            try:
                s.shutdown(socket.SHUT_RDWR)      # wakes a thread in accept() or recvfrom(); close() alone leaves the port held
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        self.socks, self.address = [], None

    def allowed(self, src: str) -> bool:
        try:
            a = ipaddress.ip_address(src)
        except ValueError:
            return False
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return any(a in r for r in (self.ranges or ([self.range] if self.range is not None else [])))

    def reply(self, packet: bytes) -> bytes | None:
        q = parse(packet)
        if q is None:
            return None
        if under(q.name, self.service) and (self.service_address or self.address):
            return answer_service(q, self.service_address or self.address)
        if ours(q.name):
            return answer(q, self.names)
        z = zone_of(q.name, self.zones)
        if z is not None:
            return answer_zone(packet, z, self.zones[z]) or failure(q, SERVFAIL)
        if not self.tls_upstreams and not self.plain:
            return failure(q, SERVFAIL)                  # strict: no upstream over TLS, and never in the clear
        if not self.slots.acquire(blocking=False):
            return failure(q, SERVFAIL)
        try:
            got = forward_tls(packet, self.tls_upstreams) if self.tls_upstreams else None
            if got is None and (not self.tls_upstreams or self.fallback_plain):
                got = forward(packet, self.servers if self.servers is not None else upstreams())
        finally:
            self.slots.release()
        return got if got is not None else failure(q, SERVFAIL)

    def _answer(self, packet: bytes) -> bytes | None:
        got = self.reply(packet)
        if got is not None and self.counted is not None and len(got) >= 12:
            try:
                self.counted(parse(packet), got)
            except Exception:             # noqa: BLE001 - a count lost never stops an answer
                pass
        return got

    def _forward_udp(self, s: socket.socket, packet: bytes, src) -> None:
        try:
            self._send(s, fit(packet, self._answer(packet)), src)
        finally:
            self.udp_slots.release()

    def _udp(self, s: socket.socket) -> None:
        while not self.stopping.is_set():
            try:
                packet, src = s.recvfrom(4096)
            except OSError:
                return
            if src is None:                       # shut down by stop()
                return
            if not self.allowed(src[0]):
                continue
            q = parse(packet)
            if q is None:
                continue
            if ours(q.name) or under(q.name, self.service) or zone_of(q.name, self.zones) or (not self.tls_upstreams and not self.plain):
                self._send(s, fit(packet, self._answer(packet)), src)
                continue
            if not self.udp_slots.acquire(blocking=False):
                self._send(s, failure(q, SERVFAIL), src)      # as many passed on as it takes at once: no thread for more
                continue
            try:
                threading.Thread(target=self._forward_udp, args=(s, packet, src), daemon=True).start()
            except RuntimeError:          # no thread to be had: this one failed, the loop kept
                self.udp_slots.release()
                self._send(s, failure(q, SERVFAIL), src)

    @staticmethod
    def _send(s: socket.socket, data: bytes | None, to) -> None:
        if data:
            try:
                s.sendto(data, to)
            except OSError:
                pass

    def _tcp(self, s: socket.socket) -> None:
        while not self.stopping.is_set():
            try:
                c, src = s.accept()
            except OSError:
                return
            if not self.allowed(src[0]) or not self.tcp_slots.acquire(blocking=False):
                c.close()                 # not the LAN's, or as many as it takes at once: closed before any thread
                continue
            try:
                threading.Thread(target=self._conn, args=(c,), daemon=True).start()
            except RuntimeError:          # no thread to be had: this one closed, the loop kept
                self.tcp_slots.release()
                c.close()

    def _conn(self, c: socket.socket) -> None:
        end = time.monotonic() + CONNECTION_SECONDS
        try:
            with c:
                c.settimeout(10)
                for _ in range(MAX_PER_CONNECTION):
                    head = _read(c, 2, end)
                    if not head:
                        return
                    data = self._answer(_read(c, struct.unpack('!H', head)[0], end))
                    if not data:
                        return
                    c.sendall(struct.pack('!H', len(data)) + data)
        except (OSError, struct.error):
            return
        finally:
            self.tcp_slots.release()


def _read(c: socket.socket, n: int, deadline: float | None = None) -> bytes:
    """n bytes, or b'' when the other end closed. deadline (time.monotonic()): past it, a timeout however slowly bytes still come."""
    out = b''
    while len(out) < n:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout('the connection\'s time is up')
            c.settimeout(min(10.0, left))
        got = c.recv(n - len(out))
        if not got:
            return b''
        out += got
    return out

