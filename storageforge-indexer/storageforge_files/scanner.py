"""SF Files' own virus scanner (the owner's answers 10 and 11): clamd, in the stack's scanner container under a user of its own
(the security review of phase 2, H1), reached on a Unix socket in a volume only the two containers share, never on a network. Every file entering the managed network from outside (an upload; later a download or an outside server's
file) is scanned here before it may reach a host.

    Clamd(socket).scan(path) -> Verdict      INSTREAM, the file sent in chunks; clamd's answer read
    Clamd(socket).version() -> (text, signatures' date)

**It fails closed.** A file is `clean` only when clamd answered OK for it with signatures at most SIGNATURES_OLD old (7 days, as the
main controller's ClamAV rule, clamav.SIGNATURES_OLD). Anything else is `flagged` (a signature matched: the name is kept, checked by
clamav.SIG_RE) or `unscannable` (clamd down, no answer in time, old signatures, over clamd's size limits, an encrypted archive or
document, which clamd reports as Heuristics.Encrypted.*, or any error); both go to quarantine and never to a host.
"""
from __future__ import annotations

import datetime as dt
import re
import socket
import struct
import time
from dataclasses import dataclass

SIGNATURES_OLD = 7 * 86400
CHUNK = 1 << 16
TIMEOUT = 120
SIG = re.compile(r'[A-Za-z0-9._:+-]{1,200}')
ENCRYPTED = ('Heuristics.Encrypted', 'Heuristics.Limits.Exceeded')


@dataclass
class Verdict:
    state: str                  # clean, flagged, unscannable
    why: str                    # the signature's name, or why it could not be scanned, or 'OK'
    signatures: str = ''        # clamd's version line, which names the signatures' version and date

    @property
    def clean(self) -> bool:
        return self.state == 'clean'

    def wire(self) -> dict:
        return {'state': self.state, 'why': self.why, 'signatures': self.signatures}


class Clamd:
    def __init__(self, address: str, timeout: float = TIMEOUT, clock=time.time):
        self.address, self.timeout, self.clock = address, timeout, clock

    def _connect(self) -> socket.socket:
        if self.address.startswith('tcp:'):                      # tests only: tcp:127.0.0.1:PORT
            host, _, port = self.address[4:].rpartition(':')
            s = socket.create_connection((host, int(port)), timeout=self.timeout)
        else:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.settimeout(self.timeout)
                s.connect(self.address)
            except BaseException:
                s.close()
                raise
        return s

    @staticmethod
    def _answer(s: socket.socket) -> str:
        buf = b''
        while not buf.endswith(b'\0') and len(buf) < 4096:
            got = s.recv(4096)
            if not got:
                break
            buf += got
        return buf.rstrip(b'\0').decode('utf-8', 'replace').strip()

    def version(self) -> tuple[str, int | None]:
        with self._connect() as s:
            s.sendall(b'zVERSION\0')
            text = self._answer(s)
        return text, signatures_date(text)

    def scan(self, path) -> Verdict:
        try:
            text, when = self.version()
        except OSError as exc:
            return Verdict('unscannable', f'the scanner is not answering ({type(exc).__name__})')
        if when is None:
            return Verdict('unscannable', 'the scanner does not say how old its signatures are', text)
        if self.clock() - when > SIGNATURES_OLD:
            return Verdict('unscannable', f'the signatures are older than {SIGNATURES_OLD // 86400} days', text)
        try:
            with self._connect() as s, open(path, 'rb') as f:
                s.sendall(b'zINSTREAM\0')
                while block := f.read(CHUNK):
                    s.sendall(struct.pack('>I', len(block)) + block)
                s.sendall(struct.pack('>I', 0))
                answer = self._answer(s)
        except OSError as exc:
            return Verdict('unscannable', f'the scan did not finish ({type(exc).__name__})', text)
        return verdict_of(answer, text)


def verdict_of(answer: str, signatures: str = '') -> Verdict:
    """clamd's answer to INSTREAM: 'stream: OK', 'stream: NAME FOUND', or '... ERROR'."""
    if answer == 'stream: OK':
        return Verdict('clean', 'OK', signatures)
    m = re.fullmatch(r'stream: (\S+) FOUND', answer)
    if m:
        name = m.group(1) if SIG.fullmatch(m.group(1)) else 'unnamed'
        if name.startswith(ENCRYPTED):
            return Verdict('unscannable', f'encrypted or over the scan limits ({name})', signatures)
        return Verdict('flagged', name, signatures)
    if 'size limit exceeded' in answer:
        return Verdict('unscannable', 'over the scanner\'s size limit', signatures)
    return Verdict('unscannable', f'the scanner said: {answer[:120] or "nothing"}', signatures)


def signatures_date(version: str) -> int | None:
    """The date in clamd's version line, 'ClamAV 1.4.1/27493/Thu Dec 11 09:31:12 2026', as epoch seconds (UTC)."""
    parts = version.split('/')
    if len(parts) < 3:
        return None
    try:
        return int(dt.datetime.strptime(parts[2].strip(), '%a %b %d %H:%M:%S %Y').replace(tzinfo=dt.timezone.utc).timestamp())
    except ValueError:
        return None
