"""The exit's DNS for its remote devices (edgedevices.py): a small resolver on the exit's client address, port 53, UDP and TCP.

    <resource>.edge.internal   answered here, A, with the exit's client address (where its nginx serves the private resources);
                               another type gets an empty answer, a name under edge.internal the exit does not serve gets NXDOMAIN
    any other name             passed to the exit's own resolver (/etc/resolv.conf) and its answer passed back as it came

Why other names are passed on: the WireGuard apps send every DNS question to the tunnel's DNS server when one is set, so a phone
whose tunnel names this one asks it for everything. The exit forwards only those questions: no other traffic of a device leaves
it (its firewall drops and logs the rest). Only the client network's addresses are answered; nothing here is cached or logged.

It is Python's standard library only: the exit's image needs no resolver package, and it answers nothing but A for its own names.
"""
from __future__ import annotations

import ipaddress
import os
import random
import socket
import struct
import threading

SUFFIX = 'edge.internal'
TYPE_A, CLASS_IN = 1, 1
NOERROR, SERVFAIL, NXDOMAIN, REFUSED = 0, 2, 3, 5
TTL = 60
MAX_FORWARDS = 64                    # questions passed on at once; past that, SERVFAIL until one returns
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


def failure(q: Question, rcode: int) -> bytes:
    flags = 0x8000 | (q.flags & 0x0100) | 0x0080 | rcode
    return struct.pack('!6H', q.ident, flags, 1, 0, 0, 0) + q.raw_question


def forward(packet: bytes, servers: list[str], timeout: float = FORWARD_TIMEOUT) -> bytes | None:
    """The upstream's reply to packet, as it came (its id checked against a fresh one of ours), or None."""
    ident = random.randrange(65536)
    asked = struct.pack('!H', ident) + packet[2:]
    for server in servers:
        fam = socket.AF_INET6 if ':' in server else socket.AF_INET
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            try:
                s.sendto(asked, (server, UPSTREAM_PORT))
                while True:
                    data, src = s.recvfrom(65535)
                    if src[0] == server and len(data) >= 12 and data[:2] == asked[:2]:
                        return packet[:2] + data[2:]
            except OSError:
                continue
    return None


class Resolver:
    """The resolver on (address, port), for the client network range: names is the map it answers. sync() moves it when the
    address changes and stops it when there is none."""

    def __init__(self, servers: list[str] | None = None):
        self.servers = servers
        self.names: dict[str, str] = {}
        self.address: str | None = None
        self.range = None
        self.socks: list[socket.socket] = []
        self.slots = threading.BoundedSemaphore(MAX_FORWARDS)
        self.stopping = threading.Event()

    def sync(self, cfg: dict | None, bind_port: int | None = None) -> str | None:
        """cfg: the clients.json in use (or None). Returns what changed, for the log, or None."""
        if not cfg:
            if self.address:
                self.stop()
                return 'the devices\' DNS stopped: no client network here'
            return None
        self.names = {k.lower(): v for k, v in cfg['names'].items()}
        self.range = ipaddress.ip_network(cfg['range'])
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
                s.close()
            except OSError:
                pass
        self.socks, self.address = [], None

    def allowed(self, src: str) -> bool:
        try:
            return self.range is not None and ipaddress.ip_address(src) in self.range
        except ValueError:
            return False

    def reply(self, packet: bytes) -> bytes | None:
        q = parse(packet)
        if q is None:
            return None
        if ours(q.name):
            return answer(q, self.names)
        if not self.slots.acquire(blocking=False):
            return failure(q, SERVFAIL)
        try:
            got = forward(packet, self.servers if self.servers is not None else upstreams())
        finally:
            self.slots.release()
        return got if got is not None else failure(q, SERVFAIL)

    def _udp(self, s: socket.socket) -> None:
        while not self.stopping.is_set():
            try:
                packet, src = s.recvfrom(4096)
            except OSError:
                return
            if not self.allowed(src[0]):
                continue
            q = parse(packet)
            if q is not None and ours(q.name):
                self._send(s, answer(q, self.names), src)
            else:
                threading.Thread(target=lambda p=packet, a=src: self._send(s, self.reply(p), a), daemon=True).start()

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
            if not self.allowed(src[0]):
                c.close()
                continue
            threading.Thread(target=self._conn, args=(c,), daemon=True).start()

    def _conn(self, c: socket.socket) -> None:
        with c:
            c.settimeout(10)
            try:
                while True:
                    head = _read(c, 2)
                    if not head:
                        return
                    data = self.reply(_read(c, struct.unpack('!H', head)[0]))
                    if not data:
                        return
                    c.sendall(struct.pack('!H', len(data)) + data)
            except (OSError, struct.error):
                return


def _read(c: socket.socket, n: int) -> bytes:
    out = b''
    while len(out) < n:
        got = c.recv(n - len(out))
        if not got:
            return b''
        out += got
    return out

