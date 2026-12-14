#!/usr/bin/env python3
"""storageforge-learn: the learning relay of the storage network, for a pair whose two ends are both behind NAT (the ring design,
section 3, decision 6; phase 9).

A static relay (socat, steps_sfnetpath.relay_unit) sends what the caller gives it on to the callee's own endpoint from the signed
directory. When neither end has an endpoint a relay can reach, there is nothing to send to: both ends have to call the relay, and the
relay has to learn which source address is which end. This program does that, for one pair on one UDP port, with the standard
library alone (it runs on a relay member as `python3 -I -S`, from /usr/local/sbin/storageforge-learn), and it never holds a key.

**How each end becomes known.** Both ends of the pair point the other's endpoint at this relay's port (the path probe does it, from
the signed paths, with a persistent keepalive of 25 s so their NATs keep the mapping open). Each end's WireGuard then sends its
handshake initiation here. The relay knows the pair's two public keys (from its configuration, which the controller writes from the
network), and WireGuard's mac1 is keyed with the public key of the message's recipient, so an initiation whose mac1 verifies against
one key came from the other end. That initiation makes its source address a *candidate* for that end, and the relay passes the
initiation on to the other end: to its committed address, or while it has none, to the newest candidate. Nothing is committed yet.

**When a mapping is committed.** Only when a handshake response (type 2) comes back from the address the initiation was sent to, with
mac1 keyed for the initiator and a receiver index equal to the initiation's sender index. WireGuard answers only an initiation it
could decrypt with its own private key, that carries the initiator's static key and a timestamp newer than the last it took, so an
answer means the far end accepted the initiation as its peer's. Then the initiator's source address and the responder's address are
committed for their ends, the two indexes are kept as the pair's sessions, and data (type 4) is passed on by its receiver index from
a committed address to the other committed address. Nothing else is passed on.

**Rekeys and roaming.** WireGuard makes a new handshake every two minutes while data flows; each goes through the same path and
renews the sessions and the addresses' liveness. An end whose NAT gives it a new source port (a reboot of its router, a new public
address) sends data from an address the relay does not know, which it drops; within about 15 s that end's WireGuard, hearing nothing
back, sends a new initiation from the new address, the other end answers it from its committed address, and the initiator's new
address is committed in place of the old one. An answer from an end's committed address that is live may move the other end; any
other answer moves no end that is live (heard within LIVE seconds). Addresses, sessions and candidates expire (SIDE_TTL,
SESSION_TTL, PENDING_TTL).

**Limits.** At most MAX_PENDING initiations waiting (MAX_PENDING_PER_SOURCE from one source), MAX_SESSIONS sessions, MAX_SOURCES
rate buckets; handshake messages are held to HS_RATE a second per source and HS_TOTAL_RATE a second in all. Every datagram it sends
is one it received, unchanged, to one address: it never sends more than it got, so it amplifies nothing. Anything that is not a
WireGuard message of the right type and length, with its reserved bytes zero, is dropped, and so is data from an unknown source, data
whose receiver index is no session of the end it would go to, a response or cookie reply that answers no initiation sent where it
came from, and every handshake message whose mac1 verifies against neither key. The unit around it has no capability, a user systemd
makes for it, a read-only system, TasksMax and MemoryMax; the relay table's meters drop floods before they reach it.

**What it sees, and what an attacker can do.** It sees ciphertext and metadata: which addresses talk, when and how much. It can read,
change or forge nothing: the keys, the preshared key and the counters are the pair's, end to end; it never touches a byte it passes.
mac1 is not authentication of anyone or of any content: it shows only that the sender knows the recipient's public key, and members'
public keys are in the directory. So:
  - a sender who does not know the pair's public keys (a scanner, a flood of spoofed sources) gets nothing past the mac1 check:
    nothing is learned, nothing passed on, and the meters and the rate buckets hold its cost;
  - a forged or replayed initiation from another address is passed to the far end, which does not answer it, so it commits nothing
    and redirects no leg;
  - an attacker who knows both public keys and can send from two addresses can, before the pair's first handshake through this relay
    or while both ends have been silent for LIVE seconds, answer its own initiation and be committed for both ends: the pair's
    traffic through this relay then goes nowhere. That is a denial of service of this relay for this pair, the same as a flood, and
    the ends' path probes move the pair to its next relay. It never gives the attacker content, and it cannot take a leg from an
    end that is live;
  - an on-path attacker who sees an end's traffic can race a copy of its initiation from another address, which the far end may answer
    first; the true end's next initiation (5 s later) is answered from the far end's committed address and moves it back. Such an
    attacker can drop the traffic anyway;
  - an attacker who can spoof the source address of a live, committed end can forge that end's answer to its own initiation and move
    the other end: again a denial of service only, and one that needs the NAT mapping's address and port.
The relay is trusted with availability, as every relay is, and with nothing else.

    storageforge-learn run --port PORT --key KEY[,NEXT] --key KEY[,NEXT] [--bind ADDRESS]
    storageforge-learn version

Each --key is one end: its public key, and while it rotates its next one after a comma (both are its keys until the rotation ends).
"""
import base64
import binascii
import hashlib
import hmac
import os
import select
import socket
import struct
import sys
import time

VERSION = 1
PORTS = (44000, 44999)
INIT, RESP, COOKIE, DATA = 1, 2, 3, 4
INIT_LEN, RESP_LEN, COOKIE_LEN, DATA_MIN = 148, 92, 64, 32
INIT_MAC1, RESP_MAC1 = 116, 60            # where mac1 starts: it covers every byte before it
LABEL_MAC1 = b'mac1----'

LIVE = 30                 # seconds: an end heard from within this is live, and only its far end's answer from its committed address moves it
PENDING_TTL = 15          # an initiation waits this long for its answer (WireGuard sends a new one, with a new index, after 5 s)
SESSION_TTL = 540         # three times WireGuard's REJECT_AFTER_TIME (180 s): no session older than that carries data
SIDE_TTL = 600            # an end not heard from for this long is forgotten
MAX_PENDING = 32
MAX_PENDING_PER_SOURCE = 4
MAX_SESSIONS = 16
MAX_SOURCES = 1024
HS_RATE, HS_BURST = 5.0, 20.0             # handshake messages a second from one source (WireGuard sends one every 5 s)
HS_TOTAL_RATE, HS_TOTAL_BURST = 100.0, 200.0
REPORT_EVERY = 300


def mac1_key(public: bytes) -> bytes:
    """HASH(LABEL_MAC1 || the recipient's static public key): BLAKE2s-256."""
    return hashlib.blake2s(LABEL_MAC1 + public).digest()


def mac1(key: bytes, upto: bytes) -> bytes:
    """MAC(key, the message up to mac1): keyed BLAKE2s-128."""
    return hashlib.blake2s(upto, digest_size=16, key=key).digest()


def public_key(text) -> bytes:
    """A WireGuard public key in base64 (44 characters), as 32 bytes; ValueError otherwise."""
    s = str(text or '').strip()
    if len(s) != 44 or not s.endswith('='):
        raise ValueError('a WireGuard public key is 44 characters of base64')
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError('a WireGuard public key is 44 characters of base64') from None
    if len(raw) != 32:
        raise ValueError('a WireGuard public key is 32 bytes')
    return raw


def _index(data: bytes, at: int) -> int:
    return struct.unpack_from('<I', data, at)[0]


def kind(data: bytes):
    """The WireGuard message type of a datagram of the right length with its reserved bytes zero, else None."""
    if len(data) < 4 or data[1:4] != b'\0\0\0':
        return None
    t, n = data[0], len(data)
    if (t == INIT and n == INIT_LEN) or (t == RESP and n == RESP_LEN) or (t == COOKIE and n == COOKIE_LEN):
        return t
    # no multiple of 16 here: WireGuard pads a packet to 16 bytes but never past the interface's MTU, so a full-size packet of a
    # 1420 MTU is 1452 bytes
    if t == DATA and n >= DATA_MIN:
        return t
    return None


class Forwarder:
    """The relay's tables for one pair, and its decision for each datagram: handle() gives (data, address) to send, or None. End 0
    is the owner of keys[0], end 1 of keys[1]; an end's keys are one public key, or a list of them (its key and, while it rotates,
    its next one). Pure: no socket and no clock but the `now` it is given."""

    def __init__(self, keys):
        ends = [[bytes(k)] if isinstance(k, (bytes, bytearray)) else [bytes(x) for x in k] for k in keys]
        if len(ends) != 2 or not all(1 <= len(set(e)) == len(e) <= 2 for e in ends) or set(ends[0]) & set(ends[1]):
            raise ValueError('a learning relay carries one pair: two ends, each with one or two keys of its own')
        self.keys = [e[0] for e in ends]
        self.mk = [[mac1_key(k) for k in e] for e in ends]
        self.addr = [None, None]           # the committed address of each end
        self.heard = [0.0, 0.0]            # when a datagram that checked came from it last
        self.pending = {}                  # an initiation's sender index: [its end, its source, when, where it was sent]
        self.sessions = {}                 # a receiver index: [the end that receives data with it, when]
        self.buckets = {}                  # a source: [tokens, when]
        self.total = [HS_TOTAL_BURST, None]
        self.counts = {}
        self.events = []                   # what changed, for the log

    # ── bookkeeping ──
    def _count(self, what: str) -> None:
        self.counts[what] = self.counts.get(what, 0) + 1

    def _drop(self, what: str):
        self._count('dropped: ' + what)
        return None

    def _allow(self, src, now: float) -> bool:
        """A handshake message from src within its rate and the total rate."""
        tok, at = self.total
        tok = HS_TOTAL_BURST if at is None else min(HS_TOTAL_BURST, tok + (now - at) * HS_TOTAL_RATE)
        b = self.buckets.get(src)
        if b is None:
            while len(self.buckets) >= MAX_SOURCES:
                self.buckets.pop(next(iter(self.buckets)))
            b = self.buckets[src] = [HS_BURST, now]
        mine = min(HS_BURST, b[0] + (now - b[1]) * HS_RATE)
        b[1] = now
        if tok < 1 or mine < 1:
            b[0], self.total = mine, [tok, now]
            return False
        b[0], self.total = mine - 1, [tok - 1, now]
        return True

    def live(self, end: int, now: float) -> bool:
        return self.addr[end] is not None and now - self.heard[end] < LIVE

    def end_of(self, src):
        """The end whose committed address src is, or None."""
        for end in (0, 1):
            if self.addr[end] == src:
                return end
        return None

    def _which(self, data: bytes, at: int):
        """The end whose key the message's mac1 (at `at`) is keyed for, or None."""
        got = data[at:at + 16]
        for end in (0, 1):
            for key in self.mk[end]:
                if hmac.compare_digest(mac1(key, data[:at]), got):
                    return end
        return None

    def _dest(self, end: int, now: float):
        """Where a message for this end goes: its committed address while it is live, else the newest of that address and the
        newest candidate (an initiation of that end still waiting)."""
        if self.live(end, now):
            return self.addr[end]
        best, when = self.addr[end], self.heard[end] if self.addr[end] is not None else -1.0
        for p in self.pending.values():
            if p[0] == end and p[2] > when:
                best, when = p[1], p[2]
        return best

    def _commit(self, end: int, addr, now: float) -> None:
        if self.addr[end] != addr:
            self.events.append(f'end {end} ({base64.b64encode(self.keys[end]).decode()[:8]}...) is at {_fmt(addr)}'
                               + (f', was {_fmt(self.addr[end])}' if self.addr[end] is not None else ''))
            self._count('committed')
        self.addr[end], self.heard[end] = addr, now

    def _session(self, index: int, end: int, now: float) -> None:
        self.sessions[index] = [end, now]
        while len(self.sessions) > MAX_SESSIONS:
            oldest = min(self.sessions, key=lambda k: self.sessions[k][1])
            del self.sessions[oldest]

    def _wait(self, index: int, end: int, src, now: float, to) -> None:
        mine = [k for k, p in self.pending.items() if p[1] == src]
        while len(mine) >= MAX_PENDING_PER_SOURCE:
            oldest = min(mine, key=lambda k: self.pending[k][2])
            del self.pending[oldest]
            mine.remove(oldest)
        self.pending.pop(index, None)
        while len(self.pending) >= MAX_PENDING:
            del self.pending[min(self.pending, key=lambda k: self.pending[k][2])]
        self.pending[index] = [end, src, now, to]

    def expire(self, now: float) -> None:
        for k in [k for k, p in self.pending.items() if now - p[2] > PENDING_TTL]:
            del self.pending[k]
        for k in [k for k, s in self.sessions.items() if now - s[1] > SESSION_TTL]:
            del self.sessions[k]
        for end in (0, 1):
            if self.addr[end] is not None and now - self.heard[end] > SIDE_TTL:
                self.events.append(f'end {end} forgotten: not heard from for {SIDE_TTL} s')
                self.addr[end] = None
                for k in [k for k, s in self.sessions.items() if s[0] == end]:
                    del self.sessions[k]
        for k in [k for k, b in self.buckets.items() if now - b[1] > 60]:
            del self.buckets[k]

    # ── one datagram ──
    def handle(self, data: bytes, src, now: float):
        t = kind(data)
        if t is None:
            return self._drop('not a WireGuard message')
        if t == DATA:
            end = self.end_of(src)
            if end is None:
                return self._drop('data from an unknown source')
            s = self.sessions.get(_index(data, 4))
            if s is None or s[0] != 1 - end:
                return self._drop('data for no session')
            self.heard[end] = now
            to = self.addr[1 - end]
            if to is None:
                return self._drop('data for an end not known')
            self._count('data passed')
            return data, to
        if not self._allow(src, now):
            return self._drop('over the handshake rate')
        if t == INIT:
            to_end = self._which(data, INIT_MAC1)
            if to_end is None:
                return self._drop('initiation whose mac1 is for neither key')
            end = 1 - to_end
            if self.addr[end] == src:
                self.heard[end] = now
            to = self._dest(to_end, now)
            if to == src:
                return self._drop('initiation from where it would go')
            self._wait(_index(data, 4), end, src, now, to)
            if to is None:
                return self._drop('initiation for an end not known yet (kept as a candidate)')
            self._count('initiation passed')
            return data, to
        if t == RESP:
            init_end = self._which(data, RESP_MAC1)
            if init_end is None:
                return self._drop('response whose mac1 is for neither key')
            resp_end = 1 - init_end
            p = self.pending.get(_index(data, 8))
            if p is None or p[0] != init_end or p[3] != src or p[1] == src:
                return self._drop('response to no initiation sent there')
            trusted = self.addr[resp_end] == src and self.live(resp_end, now)
            if not trusted:
                if self.addr[resp_end] not in (None, src) and self.live(resp_end, now):
                    return self._drop('response that would move a live end')
                if self.addr[init_end] not in (None, p[1]) and self.live(init_end, now):
                    return self._drop('response that would move a live end')
            self._commit(init_end, p[1], now)
            self._commit(resp_end, src, now)
            self._session(_index(data, 8), init_end, now)
            self._session(_index(data, 4), resp_end, now)
            del self.pending[_index(data, 8)]
            self._count('response passed')
            return data, p[1]
        # COOKIE: the responder under load answers an initiation with a cookie, which goes back to the initiator; it commits nothing
        p = self.pending.get(_index(data, 4))
        if p is None or p[3] != src:
            return self._drop('cookie reply to no initiation sent there')
        self._count('cookie reply passed')
        return data, p[1]

    def report(self) -> str:
        ends = ', '.join(f'end {e} {_fmt(self.addr[e]) if self.addr[e] is not None else "not known"}' for e in (0, 1))
        counts = ', '.join(f'{k} {v}' for k, v in sorted(self.counts.items()))
        return f'{ends}; {len(self.sessions)} session(s), {len(self.pending)} initiation(s) waiting; {counts or "nothing yet"}'


def _fmt(addr) -> str:
    if addr is None:
        return '-'
    host, port = addr[0], addr[1]
    if host.startswith('::ffff:'):
        host = host[7:]
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def _say(text: str) -> None:
    sys.stderr.write(f'storageforge-learn: {text}\n')
    sys.stderr.flush()


def _socket(port: int, bind):
    if bind:
        fam = socket.AF_INET6 if ':' in bind else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.bind((bind, port))
        return s
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(('::', port))
        return s
    except OSError:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(('0.0.0.0', port))
        return s


def _norm(src):
    """A source as the tables key it: the address (an IPv4 address as itself, not mapped) and the port."""
    host = src[0]
    if host.startswith('::ffff:') and '.' in host:
        host = host[7:]
    return (host, src[1])


def serve(fwd: Forwarder, sock, clock=time.monotonic, stop=None) -> None:
    """Receive, decide, send, until stop (a threading.Event, for the tests) is set; the tables expire once a second."""
    sock.setblocking(False)
    v6 = sock.family == socket.AF_INET6
    last_tick = last_report = clock()
    while stop is None or not stop.is_set():
        ready, _, _ = select.select([sock], [], [], 0.2 if stop is not None else 1.0)
        now = clock()
        if ready:
            for _ in range(256):
                try:
                    data, src = sock.recvfrom(65535)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:
                    break
                out = fwd.handle(data, _norm(src), now)
                if out is not None:
                    host, port = out[1]
                    if v6 and '.' in host:
                        host = '::ffff:' + host
                    try:
                        sock.sendto(out[0], (host, port))
                    except OSError:
                        fwd._count('could not send')
        if now - last_tick >= 1:
            fwd.expire(now)
            last_tick = now
        for e in fwd.events:
            _say(e)
        fwd.events.clear()
        if now - last_report >= REPORT_EVERY:
            _say(fwd.report())
            last_report = now


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ['version']:
        print(f'LEARN-VERSION {VERSION}')
        return 0
    if args[:1] != ['run']:
        _say('usage: storageforge-learn run --port PORT --key KEY --key KEY [--bind ADDRESS] | version')
        return 2
    port, keys, bind = None, [], None
    it = iter(args[1:])
    try:
        for a in it:
            if a == '--port':
                port = int(next(it))
            elif a == '--key':
                keys.append([public_key(k) for k in next(it).split(',')])
            elif a == '--bind':
                bind = next(it)
            else:
                raise ValueError(f'{a}: not an option this version has')
        if port is None or not PORTS[0] <= port <= PORTS[1]:
            raise ValueError(f'the port is one of {PORTS[0]}-{PORTS[1]}')
        fwd = Forwarder(keys)
    except (StopIteration, ValueError) as exc:
        _say(str(exc) or 'an option needs its value')
        return 2
    try:
        sock = _socket(port, bind)
    except OSError as exc:
        _say(f'could not listen on UDP {port}: {exc}')
        return 1
    _say(f'version {VERSION}, UDP {port}, one pair: {", ".join(base64.b64encode(k).decode()[:8] + "..." for k in fwd.keys)}; pid {os.getpid()}')
    try:
        serve(fwd, sock)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
