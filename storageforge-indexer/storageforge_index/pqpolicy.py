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

import ipaddress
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
SUBJECT_TYPES = ('host', 'device', 'address')     # address: a host not scanned yet, until its first scan
NAME_RE = re.compile(r'^[a-z0-9@._+-]{1,64}$')
# what a KEXINIT lists that is no key exchange: the extension and strict-kex markers (RFC 8308, the Terrapin fix)
PSEUDO_KEX = re.compile(r'^(ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com)$')
SUBJECT_RE = re.compile(r'^(?:[A-Za-z0-9]|::)[A-Za-z0-9._:-]{0,252}$')     # a host or device name as it is stored, or an address (::1 too): no glob, no space
SUBJECT_REFUSED = 'an exception names one host or device exactly: no wildcard, no space'
SPELLING_MAX = 300    # the longest spelling an earlier build could have stored: a name of 253 and a port, with brackets
REMEDY = ('Upgrade OpenSSH on it (9.0+ offers sntrup761x25519, 9.9+ mlkem768x25519), or grant an exception for it (by its address, '
          'for a host not scanned yet). On RHEL 9 the ssh-pq-kex step can enable sntrup761: grant a temporary exception first so the '
          'step can reach it, and remove it once the step has run.')
CONTROLLER_REMEDY = 'needs OpenSSH 9.0 or later (the container image has 10.6p1)'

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
_local_failed: dict[str, tuple[float, str]] = {}      # ssh path -> (when, why) of the last `ssh -Q kex` that did not answer
_local_lock = threading.Lock()
LOCAL_RETRY = 5.0       # seconds a failed `ssh -Q kex` is remembered, so a burst of callers does not each start ssh


# subprocess.run as it was when this module loaded. local_kex asks the real ssh what it knows; code that stands in for other commands
# by replacing subprocess.run (tests do) must not decide the policy's list for the rest of the process.
_RUN = subprocess.run


def local_kex(ssh: str = 'ssh') -> frozenset:
    """The key exchange algorithms the local OpenSSH client knows (`ssh -Q kex`), read once per process for each ssh binary (found on
    PATH), so a client upgraded in place is read again only by a new process. Only an answer is kept: exit 0 with at least one algorithm
    StorageForge knows. A failure (ssh missing, a timeout, an error exit, nothing usable) is empty, remembered for LOCAL_RETRY seconds and
    then asked again, so one bad moment at start-up does not refuse every connection until a restart; local_error() says why."""
    path = shutil.which(ssh) or ssh
    with _local_lock:
        if path in _local:
            return _local[path]
        failed = _local_failed.get(path)
        if failed and time.monotonic() - failed[0] < LOCAL_RETRY:
            return frozenset()
    why = None
    try:
        p = _RUN([path, '-Q', 'kex'], capture_output=True, text=True, timeout=10, env=child_env(), stdin=subprocess.DEVNULL)
        got = frozenset(_clean((p.stdout or '').split()[:MAX_NAMES * 2]))
        if p.returncode != 0:
            why = f'it exited with {p.returncode}'
        elif not got & frozenset(PQ_KEX + CLASSICAL_KEX):
            why = 'it listed no key exchange algorithm'
    except subprocess.TimeoutExpired:
        why = 'it did not answer within 10 s'
    except OSError as exc:
        why = exc.strerror or type(exc).__name__
    with _local_lock:
        if why:
            _local_failed[path] = (time.monotonic(), why)
            return frozenset()
        _local_failed.pop(path, None)
        _local[path] = got
    return got


def local_error(ssh: str = 'ssh') -> str | None:
    """Why the last `ssh -Q kex` gave no answer, while that is remembered; None once ssh has answered."""
    path = shutil.which(ssh) or ssh
    with _local_lock:
        if path in _local:
            return None
        failed = _local_failed.get(path)
    return failed[1] if failed else None


def forget_local() -> None:
    """Read `ssh -Q kex` again on next use (after the image's OpenSSH changed, and in tests)."""
    with _local_lock:
        _local.clear()
        _local_failed.clear()


def start_warning(conn) -> str | None:
    """The one warning `serve` logs at start when the strict policy will refuse every SSH connection, because this controller's own
    OpenSSH has nothing from PQ_KEX (or could not be asked). None under prefer, and when it has one."""
    if policy_mode(conn) != 'strict' or local_kex() & frozenset(PQ_KEX):
        return None
    if why := local_error():
        return (f'this controller could not run `ssh -Q kex` ({why}): under the strict SSH key exchange policy no SSH connection is made '
                'until it can, and it is asked again in a few seconds')
    return ("this controller's OpenSSH offers no post-quantum key exchange, so the strict SSH key exchange policy refuses every SSH "
            f'connection, to every host: the controller {CONTROLLER_REMEDY}; 8.5 at the least, for sntrup761x25519. See docs/install.md')


def _no_local(have) -> None:
    """Raises NoPQKex when this controller could not ask its own ssh at all: a different fault from an OpenSSH without post-quantum
    key exchange, and just as closed."""
    why = None if have else local_error()
    if why:
        raise NoPQKex(f"this controller could not run `ssh -Q kex` ({why}), so it cannot tell which key exchange its OpenSSH offers: "
                      'no connection is made. It is asked again in a few seconds')


def kex_list(mode: str, local=None, extra: tuple = ()) -> list[str]:
    """The KexAlgorithms value for a mode, in policy order, kept to what the local client knows. extra: classical algorithms one
    destination needs beyond CLASSICAL_KEX (a legacy device's sha1 groups), added only in prefer mode. Raises NoPQKex when strict
    leaves nothing, and when prefer leaves nothing either."""
    if mode not in MODES:
        raise ValueError(f'unknown SSH key exchange mode {mode!r}')
    have = local_kex() if local is None else frozenset(local)
    if local is None:
        _no_local(have)
    pq = [k for k in PQ_KEX if k in have]
    if mode == 'strict':
        if not pq:
            raise NoPQKex(f"this controller's OpenSSH offers no post-quantum key exchange: it {CONTROLLER_REMEDY}")
        return pq
    out = pq + [k for k in (*CLASSICAL_KEX, *extra) if k in have and k not in pq]
    if not out:
        raise NoPQKex("this controller's OpenSSH offers none of the key exchange algorithms the controller allows")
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
        raise ValueError('an exception is for a host, a device, or the address of a host not scanned yet')
    s = str(subject or '').strip()
    if subject_type == 'address':
        s = canon_address(s)
    if not SUBJECT_RE.fullmatch(s):
        raise ValueError(SUBJECT_REFUSED)
    return subject_type, s


_ATON = re.compile(r'^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}$', re.I)     # what inet_aton reads as an IPv4 address


def _aton(a: str) -> str | None:
    """The dotted quad of an IPv4 address written as inet_aton (and so getaddrinfo, and ssh) reads it, hex, octal, short or one number
    (0x0a.0.0.5, 012.0.0.5, 10.5, 167772165 are 10.0.0.5), else None."""
    if not _ATON.fullmatch(a):
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(a))
    except (OSError, ValueError):
        return None


def canon_address(value) -> str:
    """One spelling for one address, as ssh would reach it: an IP literal in its compressed form (fd00:0::1 is fd00::1), an IPv4 address
    in any form inet_aton reads, or mapped into IPv6, as its dotted quad (0x0a.0.0.5 is 10.0.0.5), a DNS name in lower case without its one trailing dot
    (NAS.lan. is nas.lan). How an address is matched to the machines there and to an address exception. A spelling it cannot reduce is
    kept as it is, in lower case: it matches nothing else, so it is strict."""
    a = str(value or '').strip().strip('[]')
    if a.endswith('.'):
        a = a[:-1]
    try:
        ip = ipaddress.ip_address(a)
        return (getattr(ip, 'ipv4_mapped', None) or ip).compressed       # ::ffff:10.0.0.5 is 10.0.0.5, where ssh connects
    except ValueError:
        pass
    return _aton(a) or a.lower()


def plain_address(value) -> str:
    """value as an address exception may be granted to: one IP literal or DNS name, written plainly, else ValueError. A port inside it
    (host:port, [fd00::6]:22) or an IPv4 address in a form only inet_aton reads (0x0a.0.0.5, 10.5) is refused: each is another spelling
    of an address that a machine StorageForge knows may be reached at, and the guard below must see the one form."""
    a = str(value or '').strip()
    bare = a[1:-1] if a.startswith('[') and a.endswith(']') else a
    try:
        ipaddress.ip_address(bare.removesuffix('.'))
        return canon_address(a)
    except ValueError:
        pass
    if ':' in a or '[' in a or ']' in a:
        bare = canon_address(_without_port(a))      # the one address in it, when there is one, to say what to grant instead
        hint = f': grant it to {bare}' if bare and SUBJECT_RE.fullmatch(bare) and (_is_ip(bare) or ':' not in bare) else ''
        raise ValueError(f'{a[:80]!r} is not one address: an exception names an IP or a DNS name without a port (it covers the machine '
                         f'on every port it is reached at){hint}')
    if q := _aton(a.removesuffix('.')):
        raise ValueError(f'{a[:80]!r} is an IPv4 address written as only inet_aton reads it: grant the exception to {q} instead')
    return canon_address(a)


_PORTED = re.compile(r'\[([^\]]*)\](?::[0-9]{1,5})?|([^:\[\]]*):[0-9]{1,5}')     # [fd00::5]:22, [fd00::5], 10.0.0.5:22, nas.lan:22


def _without_port(value) -> str:
    """value with a port written in it, or the brackets around an IPv6 literal, left out: [fd00::5]:22 is fd00::5, 10.0.0.5:22 and
    nas.lan:22 are 10.0.0.5 and nas.lan. Anything else is as it was: an IPv6 literal keeps its colons."""
    a = str(value or '').strip()
    if m := _PORTED.fullmatch(a):
        return m.group(1) if m.group(1) is not None else m.group(2)
    return a


def _is_ip(a: str) -> bool:
    try:
        ipaddress.ip_address(a)
        return True
    except ValueError:
        return False


def stored_form(value) -> str | None:
    """The one form of an address exception as it was stored, what plain_address would have granted for it, with a port it was stored
    with left out (10.0.0.5:22, nas.lan:22, [fd00::5]:22, 0x0a.0.0.5, NAS.lan. are 10.0.0.5, nas.lan, fd00::5, 10.0.0.5, nas.lan): the
    forms plain_address refuses, which a build from before addresses had one form took. None when it is no one address at all."""
    one = canon_address(_without_port(value))
    try:
        return one if one and plain_address(one) == one and SUBJECT_RE.fullmatch(one) else None
    except ValueError:
        return None


def _label(t: str, s: str) -> str:
    return f'{t} {s}'


def known_subject(conn, subject_type: str, subject: str) -> str:
    """The stored name of a host (by name or the address it is reached at) or device (by name), or ValueError: an exception is only for a
    machine StorageForge knows, so a typo cannot quietly cover nothing. An address is itself: one IP or DNS name, checked as it is."""
    subject_type, s = _subject(subject_type, subject)
    if subject_type == 'address':
        return s
    if subject_type == 'host':
        name = conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h) OR lower(ssh_host) = lower(:h) ORDER BY host_id LIMIT 1', {'h': s})
    else:
        name = conn.scalar('SELECT name FROM network_devices WHERE name = :n', {'n': s})
    if not name:
        hint = (': a host the controller has not scanned yet takes an exception for its address (type address) until its first scan'
                if subject_type == 'host' else '')
        raise ValueError(f'{s[:80]!r} is not a known {subject_type}{hint}')
    return name


def host_named(conn, value) -> str | None:
    """The stored name of the host value names (by its name, not its address), or None: what a caller that holds a host's name passes
    as the subject, so its own exception decides rather than whatever else shares its address."""
    try:
        return conn.scalar('SELECT hostname FROM hosts WHERE lower(hostname) = lower(:h) ORDER BY host_id LIMIT 1', {'h': str(value or '')})
    except Exception:
        return None


def grant(conn, subject_type: str, subject: str, reason, actor: str, days=None, now: int | None = None, hide=()) -> dict:
    """An ssh-kex exception for one host or device, or for the address of a host not scanned yet (it becomes that host's at its first
    scan, adopt_address): a reason is required, an expiry is optional (days from now). Granting again replaces the earlier one, so the
    record says who decided last and why. An address is granted only as plain_address takes it. hide: the kinds of machine the caller
    may not see (routes_pq.hidden), which a refusal then does not name."""
    if subject_type == 'address':
        subject = plain_address(subject)
    subject_type, s = _subject(subject_type, subject)
    name = known_subject(conn, subject_type, s)
    if subject_type == 'address':
        mine = [x for x in subjects_of(conn, name) if x[0] != 'address']
        if any(t in hide for t, _ in mine):
            kinds = sorted({t for t, _ in mine})
            raise ValueError(f'{name[:80]} is where {" and ".join("a " + t for t in kinds)} the controller knows is reached: an account '
                             f'with {" and ".join(k + "s.view" for k in kinds)} can grant the exception to it by name')
        if mine:
            raise ValueError(f'{name[:80]} is where {", ".join(_label(t, n) for t, n in mine)} is reached: grant the exception to '
                             f'{"it" if len(mine) == 1 else "each of them"} by name instead')
    why = ' '.join(str(reason or '').split())
    if len(why) < 3:
        raise ValueError('an exception needs a reason')
    if len(why) > 500:
        raise ValueError('a reason is at most 500 characters')
    now = int(now if now is not None else time.time())
    expires = None
    if days not in (None, ''):
        # a JSON number is an int or a float: true, 1.9, NaN and 1e309 (infinity) are no whole number of days, and never reach int()
        if isinstance(days, int) and not isinstance(days, bool):
            d = days
        elif isinstance(days, str) and days.strip().isascii() and days.strip().isdigit():
            digits = days.strip().lstrip('0') or '0'
            d = int(digits) if len(digits) <= 4 else 10 ** 4      # more is out of range, and past 4300 digits int() refuses on its own terms
        else:
            raise ValueError('days is a whole number')
        if not 1 <= d <= 3650:
            raise ValueError('an exception lasts 1 to 3650 days, or until it is removed')
        expires = now + d * 86400
    with conn.tx():
        conn.execute('DELETE FROM pq_exceptions WHERE kind = :k AND subject_type = :t AND lower(subject) = lower(:s)',
                     {'k': KIND, 't': subject_type, 's': name})
        for old in _old_spellings(conn, name) if subject_type == 'address' else []:    # the same address, stored as typed before
            conn.execute('DELETE FROM pq_exceptions WHERE exception_id = :i', {'i': old['id']})
        conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at, expires_at)
                        VALUES (:k, :t, :s, :r, :a, :n, :e)""",
                     {'k': KIND, 't': subject_type, 's': name, 'r': why, 'a': str(actor)[:80], 'n': now, 'e': expires})
    ex = exception_of(conn, subject_type, name, now=now) or {}
    if ex:
        ex['shared_with'] = shared_with(conn, subject_type, name)
    return ex


def revoke(conn, subject_type: str, subject: str, hide=()) -> dict | None:
    """Removes the exception and returns what it was (None when there was none). An address exception granted before addresses had one
    form (0x0a.0.0.5, nas.lan., 10.0.0.5:22) is found by its one form, and by the spelling it was stored with, whatever that is, so
    every row exceptions() flags comes off by its own name. hide: the kinds of machine the caller may not see (routes_pq.hidden): an
    address exception in an old spelling whose one form is where such a machine is reached goes with that machine, as exceptions()
    lists it, so it is left in place and answered as none, which tells nothing of where those machines are. A plain one is the
    address's own, whatever else is reached there, and comes off with the address's view alone."""
    if subject_type not in SUBJECT_TYPES:
        raise ValueError('an exception is for a host, a device, or the address of a host not scanned yet')
    raw = str(subject or '').strip()
    # no stored spelling holds a control character (PostgreSQL refuses a NUL in a query outright) or is longer than a name and a port
    if not raw.isprintable():
        raise ValueError(SUBJECT_REFUSED)
    pick = """SELECT exception_id AS id, subject_type, subject, reason, granted_by, granted_at, expires_at FROM pq_exceptions
              WHERE kind = :k AND subject_type = :t AND {} ORDER BY exception_id LIMIT 1"""
    # the spelling it was stored with first, so removing an old spelling by its name leaves the one granted again beside it
    row = conn.one(pick.format('subject = :r'), {'k': KIND, 't': subject_type, 'r': raw}) if raw and len(raw) <= SPELLING_MAX else None
    if not row:
        subject_type, s = _subject(subject_type, subject)
        row = conn.one(pick.format('lower(subject) = lower(:s)'), {'k': KIND, 't': subject_type, 's': s})
        if not row and subject_type == 'address':
            row = next((r for r in _old_spellings(conn, s)), None)
    if (row and subject_type == 'address' and (one := stored_form(row['subject'])) != row['subject'].lower()
            and any(t in hide for t, _ in _reached(conn, one))):
        return None
    if row:
        conn.execute('DELETE FROM pq_exceptions WHERE exception_id = :i', {'i': row['id']})
    return row


def _reached(conn, one: str | None) -> list[tuple[str, str]]:
    """The known hosts and devices reached at an address exception's one form (none when it is no one address)."""
    return [(t, s) for t, s in subjects_of(conn, one) if t != 'address'] if one else []


def _old_spellings(conn, address: str) -> list[dict]:
    """The address exceptions stored before addresses had one form (printer.lan., ::ffff:a00:14, fd00:0:0::7, 0x0a.0.0.5, 10.0.0.5:22) whose
    one form is address. None of them matches a destination: exception_of compares the one form."""
    rows = conn.dicts("""SELECT exception_id AS id, subject_type, subject, reason, granted_by, granted_at, expires_at FROM pq_exceptions
                         WHERE kind = :k AND subject_type = 'address' ORDER BY exception_id""", {'k': KIND})
    return [r for r in rows if r['subject'].lower() != address.lower() and stored_form(r['subject']) == address]


def exceptions(conn, now: int | None = None, include_expired: bool = True) -> list[dict]:
    """Every exception, each with expired, shared_with (the machines at its address that have none, so its address cannot widen a
    script that reaches it by that address alone: SF_KEX_PREFER's lookups, a restore test, rclone), orphan (its host or device is gone:
    remove it before a new machine of that name is reached under it), and for an address exception stored in a spelling from before
    addresses had one form (a port in it, 0x0a.0.0.5, nas.lan.), which matches nothing: no_effect, regrant (the one form to grant it to
    again, which replaces it; None when there is none, or when a known machine is reached there, which grant refuses: that machine takes
    one by name) and reached (the labels of those machines, which the web shows only to an account that may see them). For a plain
    address exception where known machines are reached too (a host or a device added after it was granted): beside, their labels, and
    beside_note, what it is then worth (beside_note); shared_with is empty, as beside_note says it."""
    now = int(now if now is not None else time.time())
    rows = conn.dicts("""SELECT exception_id AS id, kind, subject_type, subject, reason, granted_by, granted_at, expires_at FROM pq_exceptions
                         WHERE kind = :k ORDER BY subject_type, subject""", {'k': KIND})
    for r in rows:
        r['expired'] = r['expires_at'] is not None and r['expires_at'] <= now
    rows = [r for r in rows if include_expired or not r['expired']]
    for r in rows:
        r['orphan'] = False
        one = stored_form(r['subject']) if r['subject_type'] == 'address' else r['subject'].lower()
        there = [_label(t, s) for t, s in _reached(conn, one)] if r['subject_type'] == 'address' else []
        r['no_effect'] = one != r['subject'].lower()
        r['reached'] = there if r['no_effect'] else []
        r['beside'] = there if not r['no_effect'] else []
        r['beside_note'] = beside_note(r['subject'], there) if r['beside'] else None
        own = bool(r['no_effect'] and one and not r['reached'] and exception_of(conn, 'address', one, now=now))
        r['regrant'] = one if r['no_effect'] and not r['reached'] and not own else None
        r['advice'] = _no_effect_advice(one, r['reached'], own) if r['no_effect'] else None
        r['shared_with'] = ([] if r['expired'] or r['no_effect'] or r['beside'] else
                            shared_with(conn, r['subject_type'], r['subject'], now=now))
        if r['subject_type'] in ('host', 'device') and not r['expired']:       # left behind, and not yet ended (migration 089 ends those)
            try:
                known_subject(conn, r['subject_type'], r['subject'])
            except ValueError:
                r['orphan'] = True
    return rows


def beside_note(address: str, labels, unseen: bool = False) -> str | None:
    """What a plain address exception is worth where known machines are reached at its address too, as the crypto inventory, `crypto
    exceptions` and the policy card say it. A destination at the address and the port one of them is reached at is that machine, so
    its own exception decides there, and so it does in a script that runs on a host, which cannot see the port (subjects_of); the
    address's decides StorageForge's own ssh on every other port, such as a host's key install and first scan, until a host's scan
    makes it that host's (adopt_address). labels: the machines the reader may see; unseen: there are others, which are not named."""
    who = list(labels or []) + (['one or more machines your account may not see'] if unseen else [])     # not how many
    if not who:
        return None
    one = len(who) == 1 and not unseen
    hosts = [x.split(' ', 1)[1] for x in labels or [] if x.startswith('host ')]
    text = (f'{" and ".join(who)} {"is" if one else "are"} reached at {address} too: at {"its" if one else "their"} port, and in scripts '
            f'that run on hosts (which cannot see a port), {"its own exception decides" if one else "their own exceptions decide"}, or the '
            'policy where there is none. This exception decides the controller\'s own ssh to every other port, such as a new host\'s key '
            'install and first scan.')
    if hosts:
        text += (f' At the next scan of {" or ".join("host " + h for h in hosts)} it becomes that host\'s exception (or is dropped, if '
                 'that host has one of its own).')
    return text[0].upper() + text[1:]


def _no_effect_advice(one: str | None, reached: list, own: bool) -> list[str]:
    """[why, what to do] for an address exception stored in a form that matches nothing: what the crypto inventory, `crypto exceptions`
    and the policy card say of it. It never points at what grant refuses: an address a known machine is reached at takes no exception,
    the machine takes one by name."""
    why = 'It is written in a form no destination is matched against any more, so it has no effect'
    if not one:
        return [f'{why}, and it is no one address.', 'Remove it, and grant the exception to one plain address, or to the machine by name, '
                'if it should go on.']
    if reached:
        who = ' and '.join(reached)
        return [f'{why}: {one} is where {who} {"is" if len(reached) == 1 else "are"} reached, which {"its" if len(reached) == 1 else "their"} '
                'own exception decides, or the policy where there is none.', f'Remove it, and grant {who} an exception by name if it should go on.']
    if own:
        return [f'{why}: {one} has an exception of its own, written in its one form, which decides.', 'Remove it.']
    return [f'{why}: the address is {one}, which the policy alone decides (post-quantum only under strict).',
            f'Grant the exception again to {one} (which replaces this one), or remove it.']


def exception_of(conn, subject_type: str, subject: str, now: int | None = None) -> dict | None:
    """The unexpired exception for one host, device or address, or None."""
    now = int(now if now is not None else time.time())
    try:
        row = conn.one("""SELECT exception_id AS id, subject_type, subject, reason, granted_by, granted_at, expires_at FROM pq_exceptions
                          WHERE kind = :k AND subject_type = :t AND lower(subject) = lower(:s)
                          AND (expires_at IS NULL OR expires_at > :n)""", {'k': KIND, 't': subject_type, 's': subject, 'n': now})
    except Exception:
        return None         # before migration 081: no exceptions, which is strict
    return row


def subjects_of(conn, address: str, port: int | None = None) -> list[tuple[str, str]]:
    """The machines an SSH destination may be: a host by its name, or by the address it is scanned at together with its SSH port (none
    stored is 22), a device by its name, or by its address together with its port. port None matches every port at the address: the
    shell side, which cannot see one. A destination that is none of them is ('address', it), which only an address exception covers.
    A connection is made to an address, and an exception is granted to a machine."""
    a = canon_address(address)
    if not a:
        return []
    want = None if port in (None, '') else int(port)
    # a DNS name in any case, with its trailing dot or without, an IP literal in any spelling: an address may be stored spelled otherwise
    # (an IPv6 one compressed or not, an IPv4 one as inet_aton reads it), so those are fetched and compared here, in canon_address's form
    v4 = " OR lower({col}) = upper({col}) OR lower({col}) LIKE '%0x%' OR lower({col}) LIKE '%ffff%'"    # no letters, hex, mapped
    v6 = " OR {col} LIKE '%:%'" if ':' in a else v4 if _aton(a) else ''
    args = {'a': a, 'b': f'[{a}]', 'c': f'{a}.'}
    out = []
    try:
        for name, at, p in conn.all('SELECT hostname, ssh_host, ssh_port FROM hosts WHERE lower(hostname) = :a OR lower(ssh_host) = :a '
                                    'OR lower(ssh_host) = :b OR lower(ssh_host) = :c' + v6.format(col='ssh_host'), args):
            if name.lower() == a or (canon_address(at) == a and (want is None or int(p or 22) == want)):
                out.append(('host', name))
        for name, at, p in conn.all('SELECT name, address, port FROM network_devices WHERE lower(name) = :a OR lower(address) = :a '
                                    'OR lower(address) = :c' + v6.format(col='address'), args):
            if name.lower() == a or (canon_address(at) == a and (want is None or int(p or 22) == want)):
                out.append(('device', name))
    except Exception:
        pass
    return list(dict.fromkeys(out)) or [('address', a)]


def decide(conn, subjects) -> dict:
    """{'mode': strict|prefer, 'why': policy|exception|shared, 'exception': row or None, 'until': epoch or None} for a connection to
    these subjects, the machines one destination may be. Under strict it is prefer only when every one of them has an unexpired
    exception: one machine's exception never widens another that shares its address. until is when the allowance ends: the earliest
    expiry among them, or None when none has one, it is strict, or it is the policy's own prefer (which ends only when the policy
    changes). why shared: some of them have an exception and some do not; 'without' names those that do not."""
    mode = policy_mode(conn)
    if mode == 'prefer':
        return {'mode': 'prefer', 'why': 'policy', 'exception': None, 'until': None}
    found = [(t, s, exception_of(conn, t, s)) for t, s in dict.fromkeys(tuple(x) for x in subjects or [])]
    if found and all(ex for _, _, ex in found):
        ends = [ex['expires_at'] for _, _, ex in found if ex['expires_at'] is not None]
        return {'mode': 'prefer', 'why': 'exception', 'exception': found[0][2], 'until': min(ends) if ends else None,
                'exceptions': [ex for _, _, ex in found]}
    if any(ex for _, _, ex in found):
        return {'mode': 'strict', 'why': 'shared', 'exception': None, 'until': None,
                'without': [_label(t, s) for t, s, ex in found if not ex]}
    return {'mode': 'strict', 'why': 'policy', 'exception': None, 'until': None}


def decision_for(conn, address: str = '', subject_type: str | None = None, subject: str | None = None, *, port: int | None = None) -> dict:
    """decide() for one destination: by naming the host or device, or else by its address and port. The one place a destination is
    matched to the machines it may be, for the controller's own ssh (mode_for) and for the scripts it writes (script_mode, and until
    for them)."""
    subjects = [(subject_type, subject)] if subject_type and subject else subjects_of(conn, address, port)
    return decide(conn, subjects)


def mode_for(conn, address: str = '', subject_type: str | None = None, subject: str | None = None, *, port: int | None = None) -> str:
    """strict or prefer for one destination: by naming the host or device, or else by its address and port."""
    return decision_for(conn, address, subject_type, subject, port=port)['mode']


def shared_with(conn, subject_type: str, subject: str, now: int | None = None) -> list[str]:
    """The other machines at a subject's addresses (any port) that have no exception: while there are any, its exception does not
    reach a script that runs on a host and names that address, since such a script cannot see the port."""
    names = [subject]
    try:
        if subject_type == 'host':
            names += [r[0] for r in conn.all('SELECT ssh_host FROM hosts WHERE lower(hostname) = lower(:h) AND ssh_host IS NOT NULL', {'h': subject})]
        elif subject_type == 'device':
            names += [r[0] for r in conn.all('SELECT address FROM network_devices WHERE name = :n AND address IS NOT NULL', {'n': subject})]
    except Exception:
        pass
    me = (subject_type, subject.lower())
    out = []
    for n in names:
        for t, s in subjects_of(conn, n):
            if (t, s.lower()) != me and t != 'address' and not exception_of(conn, t, s, now=now):
                out.append(_label(t, s))
    return list(dict.fromkeys(out))


def adopt_address(conn, hostname: str, address: str) -> dict | None:
    """At a host's first scan: an exception granted to the address it was reached at, before StorageForge knew it, becomes the host's,
    keeping who granted it, when, why and until. Returns what was moved (the row, with 'address' and 'host'), else None. When the host
    already has an exception of its own, that one stays and the address's is dropped."""
    a = canon_address(address)
    if not a or not hostname:
        return None
    try:
        row = conn.one("""SELECT exception_id AS id, subject, reason, granted_by, granted_at, expires_at FROM pq_exceptions
                          WHERE kind = :k AND subject_type = 'address' AND lower(subject) = lower(:a)""", {'k': KIND, 'a': a})
    except Exception:
        return None
    if not row:
        return None
    with conn.tx():
        conn.execute('DELETE FROM pq_exceptions WHERE exception_id = :i', {'i': row['id']})
        kept = conn.scalar("SELECT count(*) FROM pq_exceptions WHERE kind = :k AND subject_type = 'host' AND lower(subject) = lower(:h)",
                           {'k': KIND, 'h': hostname})
        if not kept:
            conn.execute("""INSERT INTO pq_exceptions (kind, subject_type, subject, reason, granted_by, granted_at, expires_at)
                            VALUES (:k, 'host', :s, :r, :a, :n, :e)""",
                         {'k': KIND, 's': hostname, 'r': row['reason'], 'a': row['granted_by'], 'n': row['granted_at'], 'e': row['expires_at']})
        conn.execute("DELETE FROM host_kex WHERE subject_type = 'address' AND lower(subject) = lower(:a)", {'a': a})
    return {**row, 'address': row['subject'], 'host': hostname, 'kept_own': bool(kept)}


def forget_machine(conn, subject_type: str, name: str, addresses=()) -> dict | None:
    """A host retired or a device removed takes its exception and its probe rows with it, so a later machine of the same name gets no
    classical allowance it was never given. Runs in the caller's transaction (retire, netdevice.remove). Returns the exception that
    went (who granted it, when, why, until), else None. addresses: where it was reached, whose rows from before it was known go too."""
    ex = conn.one("""SELECT reason, granted_by, granted_at, expires_at FROM pq_exceptions
                     WHERE subject_type = :t AND lower(subject) = lower(:s)""", {'t': subject_type, 's': name})
    conn.execute('DELETE FROM pq_exceptions WHERE subject_type = :t AND lower(subject) = lower(:s)', {'t': subject_type, 's': name})
    conn.execute('DELETE FROM host_kex WHERE subject_type = :t AND lower(subject) = lower(:s)', {'t': subject_type, 's': name})
    for a in addresses:
        if a:
            conn.execute("DELETE FROM host_kex WHERE subject_type = 'address' AND lower(subject) = lower(:a)", {'a': canon_address(a)})
    return dict(ex) if ex else None


def moved_detail(moved: dict) -> dict:
    """The audit detail of crypto.ssh_kex.exception_moved: which address's exception went to which host, and who granted it, when, why."""
    return {k: moved.get(k) for k in ('address', 'host', 'reason', 'granted_by', 'granted_at', 'expires_at', 'kept_own')}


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
    """['-o', 'KexAlgorithms=...'] for an ssh from this controller to host (an address, or a name) on port. A caller that knows which
    machine it reaches names it (subject_type, subject); otherwise the address and port decide (decision_for). conn None: the bound
    database. Raises NoPQKex when the policy leaves this client nothing to offer: the caller must not connect."""
    def pick(c):
        return mode_for(c, host, subject_type, subject, port=port)
    mode = pick(conn) if conn is not None else _with_conn(pick, DEFAULT_MODE)
    return ['-o', option(mode, extra=extra)]


# ── the shell side: one function, defined once in each script that opens SSH from a host ──
def _words(names) -> str:
    return ' '.join(names)


# No apostrophe in it: the change-plan script, which embeds it in a quoted heredoc, may hold none.
# sf_kex_for compares a destination with the words of SF_KEX_PREFER in lower case, and otherwise as written: it cannot compress an IPv6
# address or read an inet_aton form itself. So prefer_entries writes each address in canon_address's form, and as the host is stored when
# that is another word for it (what the scripts that send to a host name); a destination spelled any third way is strict, never classical.
# A writer that knows the destination passes the mode it decided (host_mode), or one of those forms.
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
    (the exception's expiry; None, until it is removed). A script cannot see the port it reaches, so each name is decided as
    decision_for decides an address with no port: a name or address that a machine without an exception also answers to is left out,
    and that destination stays strict. Which names, and until, are decided here; how a script carries them is shell_vars'."""
    if policy_mode(conn) == 'prefer':
        return [('*', None)]
    names = []
    for ex in exceptions(conn, include_expired=False):
        if ex['no_effect']:     # a port in it, or another spelling from before addresses had one form: it matches nothing, so it stays out
            continue
        names.append(ex['subject'])
        try:
            if ex['subject_type'] == 'host':
                names += [r[0] for r in conn.all('SELECT ssh_host FROM hosts WHERE lower(hostname) = lower(:h) AND ssh_host IS NOT NULL',
                                                 {'h': ex['subject']})]
            elif ex['subject_type'] == 'device':
                names += [r[0] for r in conn.all('SELECT address FROM network_devices WHERE name = :n', {'n': ex['subject']})]
        except Exception:
            pass
    out: dict[str, int | None] = {}
    for n in names:
        c = canon_address(n)
        if not c or c in out or not SUBJECT_RE.fullmatch(c):
            continue
        d = decision_for(conn, c)
        if d['mode'] == 'prefer' and d['why'] == 'exception':
            out[c] = d['until']
            # sf_kex_for compares in lower case and cannot compress an IPv6 address, so the spelling a host is stored with, which the
            # scripts that send to it name, goes in too when it is another word for the same address
            n = str(n or '').strip().strip('[]')
            if n.lower() != c and SUBJECT_RE.fullmatch(n) and canon_address(n) == c:
                out.setdefault(n.lower(), d['until'])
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
    Nothing is raised: a failure is the error, with offered empty. The whole of it, the connection included, keeps to one timeout."""
    out = {'banner': None, 'offered': [], 'pq': [], 'error': None}
    timeout = max(0.1, float(timeout))
    deadline = time.monotonic() + timeout           # connect and read share it: a server that dribbles costs timeout, no more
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


def current_offer(conn, subject_type: str, subject: str, rows=None) -> dict | None:
    """The one stored probe row that stands for a host or device now: the row on the port StorageForge reaches it at (target_of), else
    the newest. A subject keeps rows for other ports (an old ssh_port, a refusal or preflight on another port), and none of those may
    pass or fail it."""
    rows = offers(conn, subject_type, subject) if rows is None else rows
    if not rows:
        return None
    port = None
    if subject_type in SUBJECT_TYPES:
        try:
            port = target_of(conn, subject_type, subject)[2]
        except Exception:
            port = None
    for r in rows:
        if port is not None and int(r.get('port') or 22) == port:
            return r
    return max(rows, key=lambda r: r.get('probed_at') or 0)


def probe_subject(conn, subject_type: str, subject: str, timeout: float = PROBE_TIMEOUT) -> dict:
    """Probes one known host or device where it is reached, and stores what it offered. A probe that read an offer on the port in use
    takes away the subject's rows for other ports, which can only be stale now. An address is never probed here: only a machine
    StorageForge knows is, at the address and port it is stored with."""
    if subject_type not in ('host', 'device'):
        raise ValueError('a probe is for a known host or device')
    name, addr, port = target_of(conn, subject_type, subject)
    got = probe(addr, port, timeout)
    record(conn, subject_type, name, port, addr, got['offered'], got['banner'], got['error'])
    if got['offered'] and not got['error']:
        conn.execute('DELETE FROM host_kex WHERE subject_type = :t AND lower(subject) = lower(:s) AND port <> :p',
                     {'t': subject_type, 's': name, 'p': port})
    return state(conn, subject_type, name) | {'probe': got}


PROBE_POOL = 8                  # probes at once in a check of every host and device
PROBE_ALL_DEADLINE = 600        # seconds such a check may take: what has not started by then is counted as skipped


def probe_many(connect, targets, pool: int = PROBE_POOL, deadline: float = PROBE_ALL_DEADLINE, state: dict | None = None) -> dict:
    """Probes each (subject_type, subject) in targets, pool at a time, each on a database connection of its own (connect()), and starts
    none after the deadline. state is updated as it goes, so a page can read it: done, errors (a probe that read no offer), skipped."""
    from concurrent.futures import ThreadPoolExecutor
    state = state if state is not None else {}
    state.update(done=0, errors=0, skipped=0)
    end = time.monotonic() + float(deadline)
    lock = threading.Lock()

    def one(target):
        left = end - time.monotonic()
        if left <= 0:
            with lock:
                state['skipped'] += 1
            return
        bad = True
        try:
            c = connect()
            try:
                bad = bool(probe_subject(c, target[0], target[1], timeout=min(PROBE_TIMEOUT, left))['probe'].get('error'))
            finally:
                c.close()
        except Exception:
            bad = True
        with lock:
            state['done'] += 1
            state['errors'] += bad
    with ThreadPoolExecutor(max_workers=max(1, int(pool)), thread_name_prefix='sf-kex-probe') as ex:
        list(ex.map(one, targets))
    return state


def probe_address(conn, address: str, port: int = 22, timeout: float = PROBE_TIMEOUT) -> dict:
    """Where the controller first meets a machine (preflight): probe it, and store the result under the hosts and devices it already
    is, or under its address when it is none of them yet."""
    got = probe(address, port, timeout)
    subjects = subjects_of(conn, address, port)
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
    r = current_offer(conn, subject_type, subject, rows)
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
    out['shared'], out['shared_with'] = _sharing(conn, subject_type, subject)
    return out


def _sharing(conn, subject_type: str, subject: str) -> tuple[list[str], list[str]]:
    """(the other machines reached at the same address and port, those among them and at the same address on any port that have no
    exception): an address-only connection to a shared destination is widened only when all of them have one."""
    if subject_type not in ('host', 'device'):
        return [], []
    try:
        name, addr, port = target_of(conn, subject_type, subject)
    except Exception:
        return [], []
    me = (subject_type, name.lower())
    same = [_label(t, s) for t, s in subjects_of(conn, addr, port) if t != 'address' and (t, s.lower()) != me]
    return same, shared_with(conn, subject_type, name)


state = subject_state


def plan_item(conn, host: str, role: str) -> tuple[str, str] | None:
    """What a plan check says about a host a job will reach over SSH, from what the probe stored (moves.check): crit when the host
    offers classical key exchange only and the policy refuses it (strict, no exception), warn when the prefer policy lets it through,
    a note under an exception, and nothing when the host offers post-quantum key exchange or was never probed. A job script already
    installed keeps running until a plan regenerates it, and then refuses at its first ssh: this says so before that. Its callers name the
    host, as the conf the same plan writes does (host_decision for that host): an exception whose address another machine shares still
    reaches it, and only a script that reaches that address alone stays post-quantum only."""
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
        shared = (f' (its address is shared with {", ".join(st["shared_with"])}, which has no exception: a script that reaches it by that '
                  'address alone, such as a restore test\'s repository, stays post-quantum only)' if st.get('shared_with') else '')
        return 'note', f'{role} {host} offers classical key exchange only: used under the exception {ex["granted_by"]} granted: {ex["reason"]}{shared}'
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
            'controller': {'kex': local, 'pq': [k for k in PQ_KEX if k in local],
                           'error': None if local else local_error()},     # could not run `ssh -Q kex`: not the same as an old OpenSSH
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


def note_refusal(text: str, address: str, port: int | None = None, conn=None, *, subject_type: str | None = None,
                 subject: str | None = None) -> str | None:
    """explain(), and the offer recorded on the probe row of the machine the caller names, else of the hosts and devices the address and
    port belong to. When the address is shared with a machine that has no exception while another has one, the sentence says so.
    conn None: the bound database."""
    msg = explain(text, address)
    if msg is None:
        return None
    offer = their_offer(text) or []
    m = _NEGOTIATE.search(text or '')
    port = int(port or (m.group(2) if m else 22))
    said = {}

    def save(c):
        subjects = [(subject_type, subject)] if subject_type and subject else subjects_of(c, address, port)
        for t, s in subjects:
            record(c, t, s, port, address, offer, None, 'ssh refused: no matching key exchange', source='ssh')
        d = decide(c, subjects)
        if d['why'] == 'shared':
            said['shared'] = d['without']
        return True
    try:
        save(conn) if conn is not None else _with_conn(save, False)
    except Exception:
        pass
    if said.get('shared'):
        msg += (f' {str(address).strip("[]")} port {port} is also where {", ".join(said["shared"])} is reached, with no exception: an '
                'exception widens a shared address only when every machine at it has one')
    return msg
