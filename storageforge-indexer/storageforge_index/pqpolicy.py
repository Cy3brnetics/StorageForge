"""Post-quantum SSH key exchange: the one place that decides which key exchange every SSH connection StorageForge opens may use.

By the owner's directive (2026-12-03, CNSA 2.0 and NIST IR 8547), an SSH connection uses a hybrid post-quantum key exchange: X25519 or
P-256 together with ML-KEM or Streamlined NTRU Prime, so a flaw in the young lattice maths still leaves the classical half. The other
end of an SSH connection is someone else's machine, so classical key exchange stays possible, but only where a person said so:

    crypto.ssh_kex = strict (the default)   PQ only, except for a host or device with an unexpired exception (who, when, why)
    crypto.ssh_kex = prefer                 PQ first, then classical, for everyone. Classical connections are still flagged

The controller's own ssh takes kex_args() (or remote.Transport, which asks it). A script that runs on a host and opens SSH from there
carries SHELL_FN once and calls `sf_kex_opt MODE` with the mode the controller decided for that destination when it wrote the script,
since only the host knows what its own OpenSSH supports. There is never a silent classical fallback: an empty list refuses to connect.

The probe reads the key exchange names a server offers from its KEXINIT, before any login. Everything a host sends is a claim: it is
length-checked, and only names that look like algorithm names are kept.
"""
from __future__ import annotations

import re
import shutil
import socket
import subprocess
import threading
import time

from .remote import RemoteError, child_env

# In preference order. The sha1 groups are not here at all: nettransport.LEGACY adds them for a legacy device, and only in prefer mode.
PQ_KEX = ('mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com', 'mlkem768nistp256-sha256')
CLASSICAL_KEX = ('curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
                 'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512',
                 'diffie-hellman-group14-sha256')
SETTING = 'crypto.ssh_kex'
MODES = ('strict', 'prefer')
DEFAULT_MODE = 'strict'
KIND = 'ssh-kex'
SUBJECT_TYPES = ('host', 'device')
NAME_RE = re.compile(r'^[a-z0-9@._+-]{1,64}$')
# what a KEXINIT lists that is no key exchange: the extension and strict-kex markers (RFC 8308, the Terrapin fix)
PSEUDO_KEX = re.compile(r'^(ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com)$')
SUBJECT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$')      # a host or device name as it is stored: no glob, no space
REMEDY = ('Upgrade OpenSSH on it (9.0+ offers sntrup761x25519, 9.9+ mlkem768x25519; on RHEL 9 the ssh-pq-kex step can enable '
          'sntrup761), or grant an exception for it.')
CONTROLLER_REMEDY = 'needs OpenSSH 9.0 or later (the StorageForge image has 10.6p1)'

# the probe: RFC 4253 lets a server send lines before its identification, each at most 255 bytes with the CR LF
PROBE_TIMEOUT = 5.0
PROBE_HELLO = b'SSH-2.0-StorageForge_probe\r\n'
MAX_LINE = 255
MAX_PREBANNER = 8192
MAX_PACKET = 35000
MAX_NAMES = 128
SSH_MSG_KEXINIT = 20


class NoPQKex(RemoteError):
    """No key exchange this policy allows is possible: the connection is not attempted."""


def _clean(names) -> list[str]:
    out = []
    for n in names:
        if NAME_RE.fullmatch(n) and n not in out:
            out.append(n)
    return out


# ── what this machine's own ssh supports ────────────────────────────
_local: dict[str, frozenset] = {}
_local_lock = threading.Lock()


# subprocess.run as it was when this module loaded. local_kex asks the real ssh what it knows; code that stands in for other commands
# by replacing subprocess.run (tests do) must not decide the policy's list for the rest of the process.
_RUN = subprocess.run


def local_kex(ssh: str = 'ssh') -> frozenset:
    """The key exchange algorithms the local OpenSSH client knows (`ssh -Q kex`), read once per process for each ssh binary (found on
    PATH), so a client upgraded in place is read again only by a new process. Empty when ssh cannot be run or says nothing usable."""
    path = shutil.which(ssh) or ssh
    with _local_lock:
        if path in _local:
            return _local[path]
    try:
        out = _RUN([path, '-Q', 'kex'], capture_output=True, text=True, timeout=10, env=child_env(), stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ''
    got = frozenset(_clean(out.split()[:MAX_NAMES * 2]))
    with _local_lock:
        _local[path] = got
    return got


def forget_local() -> None:
    """Read `ssh -Q kex` again on next use (after the image's OpenSSH changed, and in tests)."""
    with _local_lock:
        _local.clear()


def kex_list(mode: str, local=None, extra: tuple = ()) -> list[str]:
    """The KexAlgorithms value for a mode, in policy order, kept to what the local client knows. extra: classical algorithms one
    destination needs beyond CLASSICAL_KEX (a legacy device's sha1 groups), added only in prefer mode. Raises NoPQKex when strict
    leaves nothing, and when prefer leaves nothing either."""
    if mode not in MODES:
        raise ValueError(f'unknown SSH key exchange mode {mode!r}')
    have = local_kex() if local is None else frozenset(local)
    pq = [k for k in PQ_KEX if k in have]
    if mode == 'strict':
        if not pq:
            raise NoPQKex(f"this controller's OpenSSH offers no post-quantum key exchange: it {CONTROLLER_REMEDY}")
        return pq
    out = pq + [k for k in (*CLASSICAL_KEX, *extra) if k in have and k not in pq]
    if not out:
        raise NoPQKex("this controller's OpenSSH offers none of the key exchange algorithms StorageForge allows")
    return out


def option(mode: str, local=None, extra: tuple = ()) -> str:
    return 'KexAlgorithms=' + ','.join(kex_list(mode, local, extra))


# ── the setting ─────────────────────────────────────────────────────
def policy_mode(conn) -> str:
    """crypto.ssh_kex, strict when unset or unreadable: by the owner's directive the safe reading is the default."""
    try:
        from .alerts import get_setting
        v = get_setting(conn, SETTING)
    except Exception:
        return DEFAULT_MODE
    return v if v in MODES else DEFAULT_MODE


def set_policy_mode(conn, mode: str, actor: str) -> str:
    if mode not in MODES:
        raise ValueError(f'the SSH key exchange policy is one of {", ".join(MODES)}')
    from .alerts import set_setting
    set_setting(conn, SETTING, mode, actor)
    return mode


# ── exceptions ──────────────────────────────────────────────────────
def _subject(subject_type: str, subject) -> tuple[str, str]:
    if subject_type not in SUBJECT_TYPES:
        raise ValueError('an exception is for a host or a device')
    s = str(subject or '').strip()
    if not SUBJECT_RE.fullmatch(s):
        raise ValueError('an exception names one host or device exactly: no wildcard, no space')
    return subject_type, s


def known_subject(conn, subject_type: str, subject: str) -> str:
    """The stored name of a host (by name or the address it is reached at) or device (by name), or ValueError: an exception is only for a
    machine StorageForge knows, so a typo cannot quietly cover nothing."""
    subject_type, s = _subject(subject_type, subject)
    if subject_type == 'host':
        name = conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h) OR ssh_host = :h ORDER BY host_id LIMIT 1', {'h': s})
    else:
        name = conn.scalar('SELECT name FROM network_devices WHERE name = :n', {'n': s})
    if not name:
        raise ValueError(f'{s[:80]!r} is not a known {subject_type}')
    return name


def grant(conn, subject_type: str, subject: str, reason, actor: str, days=None, now: int | None = None) -> dict:
    """An ssh-kex exception for one host or device: a reason is required, an expiry is optional (days from now). Granting again
    replaces the earlier one, so the record says who decided last and why."""
    subject_type, s = _subject(subject_type, subject)
    name = known_subject(conn, subject_type, s)
    why = ' '.join(str(reason or '').split())
    if len(why) < 3:
        raise ValueError('an exception needs a reason')
    if len(why) > 500:
        raise ValueError('a reason is at most 500 characters')
    now = int(now if now is not None else time.time())
    expires = None
    if days not in (None, ''):
        try:
            d = int(days)
        except (TypeError, ValueError):
            raise ValueError('days is a whole number') from None
        if not 1 <= d <= 3650:
            raise ValueError('an exception lasts 1 to 3650 days, or until it is removed')
        expires = now + d * 86400
    with conn.tx():
        conn.execute('DELETE FROM pq_exceptions WHERE kind = :k AND subject_type = :t AND subject = :s', {'k': KIND, 't': subject_type, 's': name})
        conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at, expires_at)
                        VALUES (:k, :t, :s, :r, :a, :n, :e)""",
                     {'k': KIND, 't': subject_type, 's': name, 'r': why, 'a': str(actor)[:80], 'n': now, 'e': expires})
    return exception_of(conn, subject_type, name, now=now) or {}


def revoke(conn, subject_type: str, subject: str) -> dict | None:
    """Removes the exception and returns what it was (None when there was none)."""
    subject_type, s = _subject(subject_type, subject)
    row = conn.one("""SELECT exception_id AS id, subject_type, subject, reason, granted_by, granted_at, expires_at FROM pq_exceptions
                      WHERE kind = :k AND subject_type = :t AND (subject = :s OR lower(subject) = lower(:s))""", {'k': KIND, 't': subject_type, 's': s})
    if row:
        conn.execute('DELETE FROM pq_exceptions WHERE exception_id = :i', {'i': row['id']})
    return row


def exceptions(conn, now: int | None = None, include_expired: bool = True) -> list[dict]:
    now = int(now if now is not None else time.time())
    rows = conn.dicts("""SELECT exception_id AS id, kind, subject_type, subject, reason, granted_by, granted_at, expires_at FROM pq_exceptions
                         WHERE kind = :k ORDER BY subject_type, subject""", {'k': KIND})
    for r in rows:
        r['expired'] = r['expires_at'] is not None and r['expires_at'] <= now
    return [r for r in rows if include_expired or not r['expired']]


def exception_of(conn, subject_type: str, subject: str, now: int | None = None) -> dict | None:
    """The unexpired exception for one host or device, or None."""
    now = int(now if now is not None else time.time())
    try:
        row = conn.one("""SELECT exception_id AS id, subject_type, subject, reason, granted_by, granted_at, expires_at FROM pq_exceptions
                          WHERE kind = :k AND subject_type = :t AND lower(subject) = lower(:s)
                          AND (expires_at IS NULL OR expires_at > :n)""", {'k': KIND, 't': subject_type, 's': subject, 'n': now})
    except Exception:
        return None         # before migration 081: no exceptions, which is strict
    return row


def subjects_of(conn, address: str) -> list[tuple[str, str]]:
    """The hosts and devices an SSH address belongs to: a host by its name or the address it is scanned at, a device by its name or
    address. A connection is made to an address, and an exception is granted to a machine."""
    a = str(address or '').strip().strip('[]')
    if not a:
        return []
    out = []
    try:
        for (name,) in conn.all('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:a) OR ssh_host = :a OR ssh_host = :b',
                                {'a': a, 'b': f'[{a}]'}):
            out.append(('host', name))
        for (name,) in conn.all('SELECT name FROM network_devices WHERE name = :a OR address = :a', {'a': a}):
            out.append(('device', name))
    except Exception:
        pass
    return list(dict.fromkeys(out))


def decide(conn, subjects) -> dict:
    """{'mode': strict|prefer, 'why': policy|exception, 'exception': row or None, 'until': epoch or None} for a connection to these
    subjects. until is when the allowance ends: the exception's expiry, or None when it has none, is strict, or is the policy's own
    prefer (which ends only when the policy changes)."""
    mode = policy_mode(conn)
    if mode == 'prefer':
        return {'mode': 'prefer', 'why': 'policy', 'exception': None, 'until': None}
    for t, s in subjects:
        ex = exception_of(conn, t, s)
        if ex:
            return {'mode': 'prefer', 'why': 'exception', 'exception': ex, 'until': ex['expires_at']}
    return {'mode': 'strict', 'why': 'policy', 'exception': None, 'until': None}


def decision_for(conn, address: str = '', subject_type: str | None = None, subject: str | None = None) -> dict:
    """decide() for one destination: by its address, or by naming the host or device. The one place a destination is matched to the
    machines it may be, for the controller's own ssh (mode_for) and for the scripts it writes (script_mode, and until for them)."""
    subjects = [(subject_type, subject)] if subject_type and subject else subjects_of(conn, address)
    return decide(conn, subjects)


def mode_for(conn, address: str = '', subject_type: str | None = None, subject: str | None = None) -> str:
    """strict or prefer for one destination: by its address, or by naming the host or device."""
    return decision_for(conn, address, subject_type, subject)['mode']


# ── the database a process uses when a caller has no connection to hand (remote.Transport) ──
_bound = {'db': None}


def bind(db) -> None:
    """From now on a connection made without a database connection to hand (remote.Transport, preflight's look at a server) reads the
    policy and the exceptions from db. Unbound, or when the database cannot be read, it is strict with no exceptions: never classical."""
    _bound['db'] = db


def _with_conn(fn, default):
    db = _bound['db']
    if db is None:
        return default
    try:
        conn = db.connect()
    except Exception:
        return default
    try:
        return fn(conn)
    except Exception:
        return default
    finally:
        try:
            conn.close()
        except Exception:
            pass


def kex_args(conn, host: str, port: int | None = None, *, subject_type: str | None = None, subject: str | None = None,
             extra: tuple = ()) -> list[str]:
    """['-o', 'KexAlgorithms=...'] for an ssh from this controller to host (an address, or a name). conn None: the bound database.
    Raises NoPQKex when the policy leaves this client nothing to offer: the caller must not connect."""
    def pick(c):
        return mode_for(c, host, subject_type, subject)
    mode = pick(conn) if conn is not None else _with_conn(pick, DEFAULT_MODE)
    return ['-o', option(mode, extra=extra)]


# ── the shell side: one function, defined once in each script that opens SSH from a host ──
def _words(names) -> str:
    return ' '.join(names)


# No apostrophe in it: the change-plan script, which embeds it in a quoted heredoc, may hold none.
SHELL_FN = r"""sf_kex_opt() { # strict|prefer|prefer@UNTIL [extra classical...] -> -oKexAlgorithms=LIST for an ssh started here: the post-quantum key exchange the OpenSSH here knows (then, in prefer mode, the classical ones). StorageForge decided the mode for the destination when it wrote this script
  local mode have k list=
  mode=$(sf_kex_mode "${1:-strict}")
  shift
  have=" $(ssh -Q kex </dev/null 2>/dev/null | tr -s "[:space:]" " ") "    # never the stdin of the script: a stream may be on it
  for k in @PQ@; do [[ $have == *" $k "* ]] && list+=${list:+,}$k; done
  if [[ -z $list && $mode != prefer ]]; then
    echo "$(uname -n 2>/dev/null): this host has no post-quantum SSH key exchange ($(ssh -V 2>&1 | head -n 1)), and the policy is strict: upgrade OpenSSH here to 9.0 or later (9.9+ for mlkem768x25519), or grant the destination an exception" >&2
    return 1
  fi
  if [[ $mode == prefer ]]; then
    for k in @CLASSICAL@ "$@"; do [[ $have == *" $k "* && ,$list, != *",$k,"* ]] && list+=${list:+,}$k; done
  fi
  [[ -n $list ]] || { echo "$(uname -n 2>/dev/null): this host offers none of the SSH key exchange algorithms StorageForge allows" >&2; return 1; }
  printf -- "-oKexAlgorithms=%s\n" "$list"
}
sf_kex_mode() { # strict|prefer|prefer@UNTIL [UNTIL] -> strict or prefer. An allowance of classical key exchange that ends carries its end (an epoch) with it: from then on, by the clock here, it is strict. So it is when UNTIL is unreadable or the clock cannot be read
  local mode=${1%%@*} until=${2:-} now
  [[ $1 == *@* ]] && until=${1#*@}
  [[ $mode == prefer ]] || { echo strict; return 0; }
  [[ $1 != *@* && -z ${2:-} ]] && { echo prefer; return 0; }
  now=$(date +%s 2>/dev/null) || now=
  if [[ $until =~ ^[0-9]{1,12}$ && $now =~ ^[0-9]{1,12}$ ]] && ((10#$now < 10#$until)); then echo prefer; return 0; fi
  echo "$(uname -n 2>/dev/null): the allowance of classical SSH key exchange StorageForge wrote here ended (until ${until:-unreadable}, now ${now:-unknown}): strict from now on. Plan it again if it should go on" >&2
  echo strict
}
sf_kex_for() { # [user@]destination -> strict or prefer. SF_KEX_PREFER, written by StorageForge with the script, names the hosts and devices with an exception, each as NAME or NAME@UNTIL (or is * when the policy is prefer); unset, everything is strict. Names compare without regard to case
  local d=${1##*@} e n
  local -a es=()
  d=${d#[}; d=${d%]}; d=${d,,}
  read -r -a es <<<"${SF_KEX_PREFER:-}" || true      # read: a * in the list is a word, never a glob of the files here
  for e in ${es[@]+"${es[@]}"}; do
    n=${e%%@*}
    [[ $n == "*" || ${n,,} == "$d" ]] || continue
    if [[ $e != *@* ]]; then echo prefer; return 0; fi
    [[ $(sf_kex_mode "prefer@${e#*@}") == prefer ]] && { echo prefer; return 0; }
  done
  echo strict
}
""".replace('@PQ@', _words(PQ_KEX)).replace('@CLASSICAL@', _words(CLASSICAL_KEX))
assert "'" not in SHELL_FN


# For storageforge-job, which runs unattended: a word for every ssh, never an empty one. REFUSED_WORD is what ssh refuses to start with.
REFUSED_WORD = '-oKexAlgorithms=refused-by-storageforge-policy'
KEX_FOR = r"""kex_for() { # strict|prefer [UNTIL] -> the -oKexAlgorithms word for an ssh this job starts: prefer only until UNTIL (sf_kex_mode). When the
  # policy leaves nothing (sf_kex_opt said why), a word ssh refuses to start with: the job fails at that ssh and never connects with less
  sf_kex_opt "$(sf_kex_mode "${1:-strict}" "${2:-}")" || echo "@REFUSED@"
}
""".replace('@REFUSED@', REFUSED_WORD)


def word(mode: str) -> str:
    """The -oKexAlgorithms word a host whose OpenSSH knows every algorithm works out for mode: what the Python mirror of a host-run
    command (backuptools.words) shows. On the host, sf_kex_opt keeps it to what that OpenSSH knows."""
    return '-o' + option(mode, local=set(PQ_KEX) | set(CLASSICAL_KEX))


def _later(a: int | None, b: int | None) -> int | None:
    return None if a is None or b is None else max(a, b)


def prefer_entries(conn) -> list[tuple[str, int | None]]:
    """(name, until) for each destination a host-run script may reach with classical key exchange too: [('*', None)] when the policy
    is prefer, else the names and addresses of every host and device with an unexpired exception, each with when its allowance ends
    (the exception's expiry; None, until it is removed). Which names, and until, are decided here; how a script carries them is
    shell_vars'."""
    if policy_mode(conn) == 'prefer':
        return [('*', None)]
    out: dict[str, int | None] = {}
    for ex in exceptions(conn, include_expired=False):
        names = [ex['subject']]
        try:
            if ex['subject_type'] == 'host':
                names += [r[0] for r in conn.all('SELECT ssh_host FROM hosts WHERE hostname = :h AND ssh_host IS NOT NULL', {'h': ex['subject']})]
            else:
                names += [r[0] for r in conn.all('SELECT address FROM network_devices WHERE name = :n', {'n': ex['subject']})]
        except Exception:
            pass
        for n in names:
            n = (n or '').strip('[]')
            if n and SUBJECT_RE.fullmatch(n):
                out[n] = _later(out[n], ex['expires_at']) if n in out else ex['expires_at']
    return list(out.items())


def prefer_names(conn) -> list[str]:
    """The destinations a host-run script may reach with classical key exchange too: ['*'] when the policy is prefer, else the names
    and addresses of every host and device with an unexpired exception. What SF_KEX_PREFER holds."""
    return [n for n, _ in prefer_entries(conn)]


def entry(name: str, until: int | None) -> str:
    """One word of SF_KEX_PREFER: NAME, or NAME@UNTIL when its allowance ends (SUBJECT_RE has no @, so the last @ is until's)."""
    return name if until is None else f'{name}@{int(until)}'


def script_entries(conn) -> list[tuple[str, int | None]]:
    """prefer_entries for a script being written: none when the database cannot be read, which is strict for everyone, never classical."""
    try:
        out = prefer_entries(conn)
    except Exception:
        return []
    _collect(('name', n, u) for n, u in out)
    return out


def shell_vars(conn, entries: list | None = None) -> str:
    """The line a host-run script carries with SHELL_FN: SF_KEX_PREFER, decided now, as the script is written, each name with when its
    allowance ends (sf_kex_for checks it on the host's clock). entries: script_entries already read for this script."""
    import shlex
    names = [entry(n, u) for n, u in (script_entries(conn) if entries is None else entries)]
    return f'SF_KEX_PREFER={shlex.quote(" ".join(names))}\n'


def script_mode(conn, subject_type: str | None = None, subject: str | None = None, address: str = '') -> str:
    """The mode a host-run script gets for one destination, decided now, as it is written (decision_for gives until with it)."""
    return decision_for(conn, address, subject_type, subject)['mode']


def mode_word(mode: str, until: int | None = None) -> str:
    """strict, prefer, or prefer@UNTIL: a mode as a script carries it per destination, for sf_kex_opt (which ends it at UNTIL)."""
    return entry('prefer', until) if mode == 'prefer' else 'strict'


def host_decision(conn, subject_type: str | None = None, subject: str | None = None, address: str = '') -> dict:
    """decision_for for a destination a host-run script names, decided now: strict when it cannot be decided, never classical."""
    try:
        d = decision_for(conn, address=address, subject_type=subject_type, subject=subject)
    except Exception:
        return {'mode': 'strict', 'why': 'policy', 'exception': None, 'until': None}
    if d['mode'] == 'prefer':
        _collect([(subject_type, subject, d['until']) if subject_type and subject else ('address', address, d['until'])])
    return d


def host_mode(conn, subject_type: str | None = None, subject: str | None = None, address: str = '') -> str:
    """mode_word of host_decision: what a script writes for one destination it names (a move step's source, a task's login)."""
    d = host_decision(conn, subject_type, subject, address)
    return mode_word(d['mode'], d['until'])


_COLLECTING = threading.local()


def _collect(destinations) -> None:
    bag = getattr(_COLLECTING, 'bag', None)
    if bag is not None:
        for d in destinations:
            if d not in bag:
                bag.append(d)


class collecting:
    """with collecting() as bag: every allowance of classical key exchange that the scripts written inside it, in this thread, carry,
    as pqallow destinations: each destination host_decision decided prefer, and each word script_entries gave SF_KEX_PREFER (('name',
    '*', None) under the prefer policy). For a writer that installs a script other modules wrote, such as a schedule, which records
    what its installed copy allows."""

    def __enter__(self) -> list:
        self.outer = getattr(_COLLECTING, 'bag', None)
        _COLLECTING.bag = []
        return _COLLECTING.bag

    def __exit__(self, *exc) -> None:
        bag, _COLLECTING.bag = _COLLECTING.bag, self.outer
        if self.outer is not None:
            _collect(bag)


# ── the probe ───────────────────────────────────────────────────────
class ProbeError(ValueError):
    """What a server sent is not an SSH identification and KEXINIT, or it sent too little in time."""


def _recv_exact(sock, n: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise ProbeError('timed out')
        sock.settimeout(left)
        try:
            chunk = sock.recv(min(n - len(buf), 65536))
        except socket.timeout:
            raise ProbeError('timed out') from None
        if not chunk:
            raise ProbeError('the server closed the connection')
        buf += chunk
    return bytes(buf)


def _read_banner(sock, deadline: float) -> tuple[str, bytes]:
    """The identification line, and whatever came after it in the same reads (the start of the first packet)."""
    data, seen = bytearray(), 0
    while True:
        nl = data.find(b'\n')
        if nl < 0:
            if len(data) >= MAX_LINE:
                raise ProbeError('a line before the SSH identification is longer than 255 bytes')
            if seen + len(data) > MAX_PREBANNER:
                raise ProbeError('no SSH identification within the first 8 KiB')
            left = deadline - time.monotonic()
            if left <= 0:
                raise ProbeError('timed out')
            sock.settimeout(left)
            try:
                chunk = sock.recv(MAX_LINE)
            except socket.timeout:
                raise ProbeError('timed out') from None
            if not chunk:
                raise ProbeError('the server closed the connection before it said SSH')
            data += chunk
            continue
        if nl + 1 > MAX_LINE:
            raise ProbeError('a line before the SSH identification is longer than 255 bytes')
        line = bytes(data[:nl])
        del data[:nl + 1]
        if line.startswith(b'SSH-'):
            text = line.rstrip(b'\r')
            if not (text.startswith(b'SSH-2.0-') or text.startswith(b'SSH-1.99-')):
                raise ProbeError('the server does not speak SSH 2')
            if any(c < 0x20 or c > 0x7e for c in text):
                raise ProbeError('the SSH identification holds characters it may not')
            return text.decode('ascii'), bytes(data)
        seen += nl + 1
        if seen > MAX_PREBANNER:
            raise ProbeError('no SSH identification within the first 8 KiB')


def parse_kexinit(payload: bytes) -> list[str]:
    """The kex_algorithms name-list of an SSH_MSG_KEXINIT payload, only the names that look like algorithm names. ProbeError on
    anything else."""
    if len(payload) < 1 + 16 + 4 or payload[0] != SSH_MSG_KEXINIT:
        raise ProbeError('the first packet is not a key exchange offer')
    n = int.from_bytes(payload[17:21], 'big')
    if n > len(payload) - 21:
        raise ProbeError('the key exchange offer is truncated')
    raw = payload[21:21 + n]
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError:
        raise ProbeError('the key exchange offer is not ASCII') from None
    return _clean(text.split(',')[:MAX_NAMES]) if text else []


def probe(host: str, port: int = 22, timeout: float = PROBE_TIMEOUT) -> dict:
    """What an SSH server offers for key exchange, read from its KEXINIT without logging in: {'banner', 'offered', 'pq', 'error'}.
    Nothing is raised: a failure is the error, with offered empty."""
    out = {'banner': None, 'offered': [], 'pq': [], 'error': None}
    deadline = time.monotonic() + max(0.1, float(timeout)) * 2       # connect, then the rest, each within timeout
    try:
        with socket.create_connection((str(host).strip('[]'), int(port)), timeout=timeout) as sock:
            sock.sendall(PROBE_HELLO)
            banner, rest = _read_banner(sock, deadline)
            out['banner'] = banner[:255]
            head = rest[:4] if len(rest) >= 4 else rest + _recv_exact(sock, 4 - len(rest), deadline)
            rest = rest[4:]
            length = int.from_bytes(head, 'big')
            if length < 1 + 4 + 1 or length > MAX_PACKET:
                raise ProbeError(f'the first packet claims {length} bytes')
            body = rest[:length] if len(rest) >= length else rest + _recv_exact(sock, length - len(rest), deadline)
            pad = body[0]
            if pad < 4 or pad > length - 2:
                raise ProbeError('the first packet has impossible padding')
            offered = parse_kexinit(body[1:length - pad])
    except ProbeError as exc:
        out['error'] = str(exc)
        return out
    except (OSError, ValueError, OverflowError) as exc:
        out['error'] = (getattr(exc, 'strerror', None) or str(exc) or type(exc).__name__)[:200]
        return out
    out['offered'] = offered
    out['pq'] = [k for k in offered if k in PQ_KEX]
    if not offered:
        out['error'] = 'the server offered no key exchange'
    return out


# ── what each host offers, stored ───────────────────────────────────
def record(conn, subject_type: str, subject: str, port: int, address: str | None, offered, banner=None, error=None,
           source: str = 'probe', now: int | None = None) -> dict:
    offered = _clean(offered or [])[:MAX_NAMES]
    pq = [k for k in offered if k in PQ_KEX]
    row = {'subject_type': subject_type, 'subject': str(subject)[:253], 'port': int(port or 22), 'address': (address or None) and str(address)[:253],
           'offered': ','.join(offered), 'pq': ','.join(pq), 'banner': (banner or None) and str(banner)[:255], 'source': source,
           'probed_at': int(now if now is not None else time.time()), 'error': (error or None) and str(error)[:300]}
    if source == 'ssh' and not offered:
        return row
    with conn.tx():
        prev = conn.one('SELECT banner FROM host_kex WHERE subject_type = :subject_type AND subject = :subject AND port = :port', row)
        if prev and source == 'ssh' and not row['banner']:
            row['banner'] = prev['banner']          # ssh's refusal quotes the offer, not the banner: keep the one the probe saw
        conn.execute('DELETE FROM host_kex WHERE subject_type = :subject_type AND subject = :subject AND port = :port', row)
        conn.execute("""INSERT INTO host_kex (subject_type, subject, port, address, offered, pq, banner, source, probed_at, error)
                        VALUES (:subject_type, :subject, :port, :address, :offered, :pq, :banner, :source, :probed_at, :error)""", row)
    return row


def _row(r: dict) -> dict:
    r = dict(r)
    r['offered'] = [x for x in (r.get('offered') or '').split(',') if x]
    r['pq'] = [x for x in (r.get('pq') or '').split(',') if x]
    r['classical'] = [x for x in r['offered'] if x not in PQ_KEX and not PSEUDO_KEX.match(x)]
    return r


def offers(conn, subject_type: str | None = None, subject: str | None = None) -> list[dict]:
    """The stored probe rows, all of them or one subject's."""
    try:
        if subject_type:
            rows = conn.dicts("""SELECT subject_type, subject, port, address, offered, pq, banner, source, probed_at, error FROM host_kex
                                 WHERE subject_type = :t AND lower(subject) = lower(:s) ORDER BY port""", {'t': subject_type, 's': subject})
        else:
            rows = conn.dicts('SELECT subject_type, subject, port, address, offered, pq, banner, source, probed_at, error FROM host_kex '
                              'ORDER BY subject_type, subject, port')
    except Exception:
        return []
    return [_row(r) for r in rows]


def target_of(conn, subject_type: str, subject: str) -> tuple[str, str, int]:
    """(stored name, address, port) to probe a host or device at."""
    name = known_subject(conn, subject_type, subject)
    if subject_type == 'host':
        r = conn.one('SELECT ssh_host, ssh_port FROM hosts WHERE hostname = :h', {'h': name}) or {}
        return name, r.get('ssh_host') or name, int(r.get('ssh_port') or 22)
    r = conn.one('SELECT address, port, transport FROM network_devices WHERE name = :n', {'n': name}) or {}
    return name, r.get('address') or name, int(r.get('port') or 22)


def probe_subject(conn, subject_type: str, subject: str, timeout: float = PROBE_TIMEOUT) -> dict:
    """Probes one known host or device where it is reached, and stores what it offered."""
    name, addr, port = target_of(conn, subject_type, subject)
    got = probe(addr, port, timeout)
    record(conn, subject_type, name, port, addr, got['offered'], got['banner'], got['error'])
    return state(conn, subject_type, name) | {'probe': got}


def probe_address(conn, address: str, port: int = 22, timeout: float = PROBE_TIMEOUT) -> dict:
    """Where the controller first meets a machine (preflight): probe it, and store the result under the hosts and devices it already
    is, or under its address when it is none of them yet."""
    got = probe(address, port, timeout)
    subjects = subjects_of(conn, address) or [('address', str(address).strip('[]'))]
    for t, s in subjects:
        try:
            record(conn, t, s, port, address, got['offered'], got['banner'], got['error'])
        except Exception:
            pass        # before migration 081, or a read-only database: the answer still goes back to the caller
    return got


def subject_state(conn, subject_type: str, subject: str, offers_rows=None, mode: str | None = None) -> dict:
    """What a host or device page shows: the key exchange it offers and whether StorageForge may use it.
    status: pq (it offers PQ), exception (classical only, with an exception), refused (classical only, strict, no exception),
    classical (classical only, prefer mode: allowed and flagged), unknown (never probed, or the probe failed)."""
    rows = offers(conn, subject_type, subject) if offers_rows is None else offers_rows
    mode = mode or policy_mode(conn)
    ex = exception_of(conn, subject_type, subject)
    r = rows[0] if rows else None
    out = {'subject_type': subject_type, 'subject': subject, 'policy': mode, 'exception': ex, 'offer': r}
    if not r or not (r['pq'] or r['classical']):
        out |= {'status': 'unknown', 'kex': None}
    elif r['pq']:
        out |= {'status': 'pq', 'kex': r['pq'][0]}
    elif ex:
        out |= {'status': 'exception', 'kex': r['classical'][0]}
    elif mode == 'prefer':
        out |= {'status': 'classical', 'kex': r['classical'][0]}
    else:
        out |= {'status': 'refused', 'kex': None}
    out['still_classical'] = bool(r and r['classical'])
    return out


state = subject_state


def plan_item(conn, host: str, role: str) -> tuple[str, str] | None:
    """What a plan check says about a host a job will reach over SSH, from what the probe stored (moves.check): crit when the host
    offers classical key exchange only and the policy refuses it (strict, no exception), warn when the prefer policy lets it through,
    a note under an exception, and nothing when the host offers post-quantum key exchange or was never probed. A job script already
    installed keeps running until a plan regenerates it, and then refuses at its first ssh: this says so before that."""
    try:
        st = subject_state(conn, 'host', known_subject(conn, 'host', host))
    except Exception:
        return None
    offer = (st.get('offer') or {}).get('offered') or []
    if st['status'] == 'refused':
        return 'crit', f'{role} {explain_offer(host, offer)}'
    if st['status'] == 'classical':
        return 'warn', (f'{role} {host} offers classical key exchange only ({st["kex"]}): the policy is prefer, so the job uses it, and it '
                        'stays flagged. Upgrade OpenSSH on it, or run the ssh-pq-kex step there')
    if st['status'] == 'exception':
        ex = st['exception']
        return 'note', f'{role} {host} offers classical key exchange only: used under the exception {ex["granted_by"]} granted: {ex["reason"]}'
    return None


def overview(conn) -> dict:
    """The policy, every exception, and the state of each host and device: what /api/crypto/ssh and `crypto` show, and what the
    crypto inventory reads."""
    mode = policy_mode(conn)
    rows = offers(conn)
    by = {}
    for r in rows:
        by.setdefault((r['subject_type'], r['subject'].lower()), []).append(r)
    subjects = []
    try:
        hosts = [r[0] for r in conn.all('SELECT hostname FROM hosts ORDER BY hostname')]
    except Exception:
        hosts = []
    try:
        devices = [r[0] for r in conn.all('SELECT name FROM network_devices ORDER BY name')]
    except Exception:
        devices = []
    for t, names in (('host', hosts), ('device', devices)):
        for n in names:
            subjects.append(subject_state(conn, t, n, by.get((t, n.lower()), []), mode))
    try:
        local = sorted(local_kex(), key=lambda k: (k not in PQ_KEX, PQ_KEX.index(k) if k in PQ_KEX else 0, k))
    except Exception:
        local = []
    return {'policy': mode, 'modes': list(MODES), 'pq_kex': list(PQ_KEX), 'classical_kex': list(CLASSICAL_KEX),
            'controller': {'kex': local, 'pq': [k for k in PQ_KEX if k in local]},
            'exceptions': exceptions(conn), 'subjects': subjects,
            'unmatched': [r for r in rows if r['subject_type'] == 'address']}


# ── a refusal says what to do ───────────────────────────────────────
_NO_MATCH = re.compile(r'no matching key exchange method found\.?\s*Their offer:\s*(\S+)')
_NEGOTIATE = re.compile(r'Unable to negotiate with (\S+) port (\d+)')


def their_offer(text: str) -> list[str] | None:
    """The server's key exchange offer when ssh's error says no algorithm matched, else None."""
    m = _NO_MATCH.search(text or '')
    if not m:
        return None
    return _clean(m.group(1).split(',')[:MAX_NAMES])


def explain(text: str, host: str | None = None) -> str | None:
    """The sentence a person sees instead of ssh's raw 'no matching key exchange method found', or None when text is another error."""
    offer = their_offer(text)
    if offer is None:
        return None
    if not host:
        m = _NEGOTIATE.search(text or '')
        host = m.group(1) if m else 'the host'
    pq = [k for k in offer if k in PQ_KEX]
    if pq:          # the host offers post-quantum key exchange, only not one this client knows: the fix is on this side
        return (f'{host} offers post-quantum key exchange ({",".join(pq)}), but none this OpenSSH knows: this side {CONTROLLER_REMEDY}, '
                '9.9 or later for mlkem768x25519')
    return explain_offer(host, offer)


def explain_offer(host: str, offer) -> str:
    """The sentence for a host whose offer (a list of names) holds no post-quantum key exchange. The extension and strict-kex markers
    are left out: they are no key exchange."""
    shown = [k for k in offer or [] if not PSEUDO_KEX.match(k)]
    return f'{host} offers no post-quantum key exchange (offer: {",".join(shown) or "nothing usable"}). {REMEDY}'


def note_refusal(text: str, address: str, port: int | None = None, conn=None) -> str | None:
    """explain(), and the offer recorded on the probe row of the hosts and devices address belongs to. conn None: the bound database."""
    msg = explain(text, address)
    if msg is None:
        return None
    offer = their_offer(text) or []
    m = _NEGOTIATE.search(text or '')
    port = int(port or (m.group(2) if m else 22))

    def save(c):
        for t, s in subjects_of(c, address) or [('address', str(address).strip('[]'))]:
            record(c, t, s, port, address, offer, None, 'ssh refused: no matching key exchange', source='ssh')
        return True
    try:
        save(conn) if conn is not None else _with_conn(save, False)
    except Exception:
        pass
    return msg
