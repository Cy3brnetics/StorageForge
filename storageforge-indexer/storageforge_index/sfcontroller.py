"""The controller's own end of the StorageForge network (roadmap section 2.1): a WireGuard interface where the controller runs.

The controller runs without root and, in Docker, with every capability dropped, so it cannot make a network interface and must not
hold a private key. Two parts do it between them:

    the link      a small root program (LINK below) with CAP_NET_ADMIN and nothing else. It makes `sf0` and its key pair, keeps
                  the private key in a folder only it can read, and applies what the controller asks for
    the controller  writes what it wants (address, port, peers by public key) and reads what the link reports (public keys,
                  addresses, handshakes)

They share two folders and nothing else. The controller writes the `want` folder and the link only reads it; the link writes the
`state` folder and the controller only reads it. Neither file holds a secret. The link checks every line of the want file before it
acts on it, because the program that writes it is the one a break-in would start from: a line that is not an address, a port or a
WireGuard public key stops the pass, and nothing in the file can name a file, a command or an interface other than `sf0`.

The one secret the two share is each peer's preshared key (sfnetwork.py makes one per pair). A peer line of the want file names it
by its vault secret's name, and the key itself is a file of that name in `sf0.psk.d` beside the want file: mode 0640, so the link
reads it through the controller's group (docker-compose.sfnet.yml gives the link that group and no other right), and nobody else.
The link reads it into a private file of its own for wg, removed straight after, and reports per peer only whether a key is set
and, once wg took one from it, that key's name and when: the controller counts its end of a pair as holding the key on that alone.

In Docker the link is the `sfnet` service of docker-compose.sfnet.yml, which shares the controller's network namespace. A
controller that runs on a host needs no link when that host is scanned: the host joins like any other and the controller is said
to run on it (sfnetwork.controller_on). Otherwise the link runs there as a systemd unit (docs/infrastructure-map.md). The private key is made where the link runs and is never in the database, in a
want or state file, in a log or on a command line.

    configured()        whether this controller was started with the two folders
    reading()           what the link last reported, as a scan's WireGuard reading; None when it is not running
    want(...)           the text of the want file
    write(text)         put it in place
    write_psk(values)   the peers' preshared keys beside it, by name; a key no longer named is removed
    write_path(conf)    the path probe's configuration beside it (link version 3): the link runs the probe (ringpath.AGENT, which it
                        carries itself) on sf0 with it, so the controller's own pairs are measured, and steered where the controller's
                        end is their caller, as the members' are
    path_state()        what the link's probe last wrote, checked
    ui_lines(ui)        the want file's uilock section (link version 4): the lock of the controller's own web UI (lockdown.py, stage D).
                        The link loads `table inet storageforge_ui` from it, in the network it runs in: the UI's port answers on sf0 to
                        the operator devices' /32s, to the break-glass addresses, on loopback, and to nobody else. The section carries a
                        sequence number and a deadline: the link takes the table away at the deadline unless the controller wrote the
                        same sequence number as confirmed. From link version 5 the kernel holds that deadline too (the table's set
                        armed times out then), so a link killed outright leaves a table that no longer acts; and the link reports
                        which ports a DNAT rule forwards where it runs and which Docker's userland proxy holds (report()'s
                        forwarded and userland), so the lock is offered only where a connection to the UI keeps its source
    with_ui(text, ui)   the want file it was, with that section put in place (or taken away): nothing else in it changes
    routes (link 5)     the link routes on sf0 each range a peer carries beyond the network's (a management subnet, mgmtgw.py), so the
                        controller itself reaches what is behind a gateway, and takes a route away once no peer carries it. report()
                        gives the routes it holds and the ranges it would not route for a route here on another interface
"""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import time
from pathlib import Path

from . import inframeasure, ringpath, sfnet

NAME = 'StorageForge controller'          # the member's name: no scanned host can have a space in its own
STALE = 60                                # seconds without a report: the link is not running
MAX_STATE = 1 << 20
WANT_ENV, STATE_ENV = 'STORAGEFORGE_SFNET_WANT', 'STORAGEFORGE_SFNET_STATE'
ALLOWED = re.compile(r'\d{1,3}(\.\d{1,3}){3}/\d{1,2}(,\d{1,3}(\.\d{1,3}){3}/\d{1,2})*')
ENDPOINT = re.compile(r'([A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?|\[[0-9A-Fa-f:]{2,39}\]):\d{1,5}')
PSK_REF = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')       # a vault secret's name (names.SECRET)
PSK_VALUE = re.compile(r'[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=')  # 32 bytes in base64, as wg genkey prints
STAMP, VERSION = inframeasure.STAMP, inframeasure.PORT   # ASCII digits, bounded, as a host's reading is read
LINK_VERSION = 5                          # the LINK below, which reports it; one that reports none is from before preshared keys
LINK_PROBE = 3                            # the first link version that runs the path probe
LINK_UILOCK = 4                           # the first that takes the uilock section and loads the UI's table
LINK_UI_SAFE = 5                          # the first whose table's deadline is in the kernel, and that says which ports a DNAT rule
                                          # forwards and which Docker's userland proxy holds: the lock is offered from it on
LINK_ROUTES = 5                           # the first that routes what a peer carries beyond the network's range (a management subnet)
UI_TABLE = 'storageforge_ui'
UI_STATES = ('off', 'window', 'locked', 'expired', 'failed', 'down')
MAX_UI_OPERATORS, MAX_UI_BREAKGLASS = 512, 64
PATH_STATE = '/run/storageforge-sfnet/state/sf0.path.json'   # where the link's probe writes (the link names it to the probe itself)
MAX_PATH_CONF = 256 * 1024
OLD_REFUSAL = 'the want file is of a version this link does not know'   # what that one says of a want file naming a preshared key
OLD_LINK = ('the link is from an earlier release: install the new one, which `storageforge-index sfnet link` prints, in its place as root, '
            'then restart storageforge-sfnet-link (in Docker, recreating the sfnet service with the stack brings it)')


def _dir(env: str) -> Path | None:
    value = os.environ.get(env, '').strip()
    return Path(value) if value else None


def configured() -> bool:
    return bool(_dir(WANT_ENV) and _dir(STATE_ENV))


def _file(env: str, kind: str) -> Path | None:
    folder = _dir(env)
    return folder / f'{sfnet.INTERFACE}.{kind}' if folder else None


def report() -> dict:
    """{'running', 'error', 'age', 'interfaces', 'version', 'old', 'refs'}: what the link last said. Nothing here is trusted beyond
    what a host's own reading is: it is parsed by the same reader, which keeps public keys and drops every other line. version: the
    link's own (None from a link before LINK_VERSION); old: the link is older than this controller, which then says to install it
    again (OLD_LINK). refs: {peer public key: (the name of the preshared key the link gave it, when)}, the proof sfnetwork counts;
    listed: every peer the link has, named or not (a member in the middle of a rotation has two). ui: what it said of the UI's table;
    listening, forwarded, userland: the TCP ports that listen where it runs, those a DNAT rule there forwards, and those Docker's userland
    proxy holds there (link version 5)."""
    path = _file(STATE_ENV, 'state')
    out = {'configured': configured(), 'running': False, 'error': None, 'age': None, 'interfaces': None, 'version': None, 'old': False, 'refs': {}, 'listed': set(),
           'ui': None, 'listening': set(), 'forwarded': set(), 'userland': set(), 'routes': set(), 'route_clash': set()}
    if path is None:
        return out
    try:
        if path.stat().st_size > MAX_STATE:
            return {**out, 'error': 'the link wrote more than it ever should'}
        lines = path.read_text(errors='replace').splitlines()
    except OSError:
        return out
    stamp = next((line.split('\t')[1] for line in lines if line.startswith('t\t') and STAMP.fullmatch(line.split('\t')[1])), None)
    if stamp is None:
        return out
    out['age'] = max(0, int(time.time()) - int(stamp))
    out['running'] = out['age'] <= STALE
    out['error'] = next((line.split('\t', 1)[1][:200] for line in lines if line.startswith('x\t')), None)
    out['version'] = next((int(line[2:]) for line in lines if line.startswith('v\t') and VERSION.fullmatch(line[2:])), None)
    out['old'] = (out['version'] or 1) < LINK_VERSION or out['error'] == OLD_REFUSAL
    if out['running']:
        out['interfaces'] = inframeasure.parse_wireguard(lines)
        for f in (line.split('\t') for line in lines if line.startswith('k\t')):
            if len(f) >= 4 and f[1] == sfnet.INTERFACE and sfnet.WGKEY.fullmatch(f[2]):
                out['listed'].add(f[2])
            if len(f) == 6 and f[1] == sfnet.INTERFACE and sfnet.WGKEY.fullmatch(f[2]) and f[3] == '1' and PSK_REF.fullmatch(f[4]) \
                    and STAMP.fullmatch(f[5]):
                out['refs'][f[2]] = (f[4], int(f[5]))
        out['ui'] = _ui_report(lines)
        for key, tag in (('listening', 'ul'), ('forwarded', 'uf'), ('userland', 'uu')):
            out[key] = {int(f[1]) for f in (line.split('\t') for line in lines if line.startswith(tag + '\t'))
                        if len(f) == 2 and f[1].isdigit() and len(f[1]) <= 5 and 0 < int(f[1]) < 65536}
        for tag, key in (('ro', 'routes'), ('rc', 'route_clash')):
            out[key] = {f[2] for f in (line.split('\t') for line in lines[:5000] if line.startswith(tag + '\t'))
                        if len(f) == 3 and f[1] == sfnet.INTERFACE and _cidr(f[2])}
    return out


UI_SEEN = re.compile(r'\d{1,3}(\.\d{1,3}){3}')


def _cidr(text: str) -> bool:
    """Whether a route the link reported is an IPv4 network as it writes one (a.b.c.d/n, no host bits)."""
    if not re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}/\d{1,2}', text or ''):
        return False
    try:
        ipaddress.ip_network(text)
    except ValueError:
        return False
    return True


def _ui_report(lines: list[str]) -> dict | None:
    """What the link said of the UI's table (link version 4): {'seq', 'state', 'seen', 'dropped'}. seq: the sequence number of the
    section it acted on (None with none); state: off (no table), window (loaded, not confirmed, before its deadline), locked (loaded,
    confirmed), expired (the deadline passed unconfirmed: taken away), failed (nft refused it, or is not there), down (sf0 is not up
    here: taken away, since nobody could reach the UI over it); seen: the operator addresses that opened a connection to the UI's port
    over sf0 in the last 15 minutes, as the link's own table recorded them; dropped: what its drop counted. None from an older link."""
    u = next((line.split('\t') for line in lines if line.startswith('u\t')), None)
    if u is None or len(u) < 3 or u[2] not in UI_STATES or not (u[1] == '-' or STAMP.fullmatch(u[1])):
        return None
    seen = sorted({f[1] for f in (line.split('\t') for line in lines if line.startswith('us\t')) if len(f) == 2 and UI_SEEN.fullmatch(f[1])})
    dropped = next((int(f[1]) for f in (line.split('\t') for line in lines if line.startswith('ud\t')) if len(f) == 2 and STAMP.fullmatch(f[1])), 0)
    return {'seq': None if u[1] == '-' else int(u[1]), 'state': u[2], 'seen': seen, 'dropped': dropped}


def reading() -> list | None:
    """The controller's WireGuard interfaces as the link sees them, in the shape of a host's reading. None: no link is running."""
    return report()['interfaces']


def want(network: dict, member: dict | None, peers: list[dict], rotation: tuple[str, str | None] | None = None, psk: dict | None = None,
         ui: dict | None = None) -> str:
    """The want file: the interface, each peer, and the half of a rotation that is due. A member that is revoked or gone asks for
    the interface to be removed. Every value is checked here as well as by the link. psk: {peer host: the name of its preshared
    key}; a peer line then names it in a sixth field, and the file is version 2, which a link from before preshared keys refuses
    rather than reads without them."""
    psk = {h: n for h, n in (psk or {}).items() if n}
    if member is None or member['state'] == 'revoked':
        return '\n'.join(['v\t1', f'x\t{sfnet.INTERFACE}']) + '\n'
    named = any(p.get('host') in psk for p in peers)
    lines = ['v\t2' if named else 'v\t1']
    prefix = network['range'].split('/')[1]
    lines.append(f'i\t{sfnet.INTERFACE}\t{member["address"]}/{prefix}\t{int(network["port"])}')
    for p in peers:
        allowed, endpoint, keepalive = ','.join(p['allowed']), p.get('endpoint') or '', str(p.get('keepalive') or '')
        ref = psk.get(p.get('host')) or ''
        if not sfnet.WGKEY.fullmatch(p['public_key']) or (allowed and not ALLOWED.fullmatch(allowed)) or (endpoint and not ENDPOINT.fullmatch(endpoint)) or (keepalive and not keepalive.isdigit()) \
                or (ref and not PSK_REF.fullmatch(ref)):
            raise sfnet.NetworkError(f'a peer of the controller is not one the link would take: {p.get("host")}')
        fields = ['p', p['public_key'], allowed or '-', endpoint or '-', keepalive or '-'] + ([ref or '-'] if named else [])
        lines.append('\t'.join(fields))
    if rotation:
        phase, key = rotation
        if phase not in ('prepare', 'switch', 'cancel') or (phase == 'switch' and not sfnet.WGKEY.fullmatch(key or '')):
            raise sfnet.NetworkError('a rotation is prepare, switch with a key, or cancel')
        lines.append(f'r\t{phase}\t{key if phase == "switch" else "-"}')
    if ui:
        lines[0] = 'v\t4'
        lines += ui_lines(ui)
    return '\n'.join(lines) + '\n'


def _single(a: str, version: int | None = None) -> str:
    import ipaddress
    try:
        ip = ipaddress.ip_interface(str(a).strip())
    except ValueError:
        raise sfnet.NetworkError(f'{a!r} is not an address') from None
    if ip.network.num_addresses != 1 or ip.ip.is_unspecified or ip.ip.is_multicast or (version and ip.version != version):
        raise sfnet.NetworkError(f'the UI lock takes single addresses only, never {a}')
    return ip.ip.compressed


def ui_lines(ui: dict) -> list[str]:
    """The uilock section: `u SEQ DEADLINE PORT CONFIRMED` (CONFIRMED: the sequence number it confirms, or -), then `o ADDRESS` per
    operator device address (IPv4, the operator slice) and `g ADDRESS` per break-glass address (one address each, IPv4 or IPv6).
    Checked here as the link checks it."""
    seq, deadline, port = ui.get('seq'), ui.get('deadline'), ui.get('port')
    if type(seq) is not int or not 1 <= seq < 10 ** 12 or type(deadline) is not int or not 0 < deadline < 10 ** 12 \
            or type(port) is not int or not 1 <= port <= 65535:
        raise sfnet.NetworkError('the UI lock needs a sequence number, a deadline and a port')
    done = ui.get('confirmed')
    if done is not None and done != seq:
        raise sfnet.NetworkError('the UI lock confirms its own sequence number only')
    ops = sorted({_single(a.split('/')[0] if str(a).endswith('/32') else a, 4) for a in ui.get('operators') or []})
    bg = sorted({_single(a) for a in ui.get('breakglass') or []})
    if not ops:
        raise sfnet.NetworkError('the UI lock needs an operator device: it would answer nobody over sf0')
    if len(ops) > MAX_UI_OPERATORS or len(bg) > MAX_UI_BREAKGLASS:
        raise sfnet.NetworkError('the UI lock has more addresses than the link takes')
    return ([f'u\t{seq}\t{deadline}\t{port}\t{seq if done else "-"}'] + [f'o\t{a}' for a in ops] + [f'g\t{a}' for a in bg])


def with_ui(text: str, ui: dict | None) -> str:
    """The want file as it was, its uilock section replaced by this one (None: taken away), and its version line with it: 4 with a
    section, else what the rest of the file needs (2 when a peer names a preshared key, else 1)."""
    rest = [line for line in (text or '').splitlines() if line and line.split('\t', 1)[0] not in ('v', 'u', 'o', 'g')]
    if ui and not any(line.startswith('i\t') for line in rest):
        raise sfnet.NetworkError('the controller\'s link has no interface to lock the UI on: apply the controller first')
    named = any(line.startswith('p\t') and len(line.split('\t')) >= 6 and line.split('\t')[5] != '-' for line in rest)
    head = 'v\t4' if ui else ('v\t2' if named else 'v\t1')
    return '\n'.join([head] + rest + (ui_lines(ui) if ui else [])) + '\n'


def wanted() -> str | None:
    path = _file(WANT_ENV, 'want')
    try:
        return path.read_text() if path else None
    except OSError:
        return None


def write(text: str):
    path = _file(WANT_ENV, 'want')
    if path is None:
        raise sfnet.NetworkError('this controller was not started with a link for the storage network: see docs/infrastructure-map.md')
    tmp = path.with_suffix('.tmp')
    try:
        tmp.write_text(text)
        os.chmod(tmp, 0o644)             # the link reads it as another user; nothing in it is secret
        os.replace(tmp, path)
    except OSError as exc:
        raise sfnet.NetworkError(f'could not write what the controller wants: {exc.strerror}') from None


def wanted_path() -> str | None:
    path = _file(WANT_ENV, 'path')
    try:
        return path.read_text() if path else None
    except OSError:
        return None


def write_path(conf: str | None):
    """The path probe's configuration for the link (ringpath.agent_conf), or None to have the link stop its probe."""
    path = _file(WANT_ENV, 'path')
    if path is None:
        if conf:
            raise sfnet.NetworkError('this controller was not started with a link for the storage network: see docs/infrastructure-map.md')
        return
    try:
        if conf is None:
            path.unlink(missing_ok=True)
            return
        if len(conf.encode()) > MAX_PATH_CONF:
            raise sfnet.NetworkError('the path probe\'s configuration is larger than the link takes')
        tmp = path.with_suffix('.path-tmp')
        tmp.write_text(conf)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError as exc:
        raise sfnet.NetworkError(f'could not write the path probe\'s configuration: {exc.strerror}') from None


def path_state() -> tuple[dict, int] | None:
    """(what the link's path probe last wrote, checked by ringpath.parse_state; when it wrote it), or None."""
    path = _file(STATE_ENV, 'path.json')
    if path is None:
        return None
    try:
        st = path.stat()
        if st.st_size > MAX_STATE:
            return None
        got = ringpath.parse_state(path.read_text(errors='replace'))
    except OSError:
        return None
    return (got, int(st.st_mtime)) if got is not None else None


def psk_dir() -> Path | None:
    folder = _dir(WANT_ENV)
    return folder / f'{sfnet.INTERFACE}.psk.d' if folder else None


def write_psk(values: dict[str, str]):
    """The preshared keys the want file names, one file each under its name, mode 0640 in a folder of mode 0750: the link reads them
    through the controller's group. Each is written to a new file and renamed over the old, and a key no longer named is removed.
    Nothing is written when the folder is a link or not a folder: a break-in that put one there gets no key."""
    folder = psk_dir()
    if folder is None:
        if values:
            raise sfnet.NetworkError('this controller was not started with a link for the storage network: see docs/infrastructure-map.md')
        return
    try:
        if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
            raise sfnet.NetworkError(f'{folder.name} is not a folder: no preshared key is written')
        folder.mkdir(mode=0o750, exist_ok=True)
        os.chmod(folder, 0o750)
        for name, value in values.items():
            if not PSK_REF.fullmatch(name) or not PSK_VALUE.fullmatch(value or ''):
                raise sfnet.NetworkError('a preshared key for the link is not one: nothing more is written')
            tmp = folder / f'.{name}.part'
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
            try:
                os.write(fd, (value + '\n').encode())
                os.fchmod(fd, 0o640)
            finally:
                os.close(fd)
            os.replace(tmp, folder / name)
        for f in folder.iterdir():
            if f.name not in values:
                f.unlink()
    except OSError as exc:
        raise sfnet.NetworkError(f'could not write the preshared keys for the link: {exc.strerror}') from None


# The link. Bash, run as root with CAP_NET_ADMIN: `storageforge-sfnet-link run` loops, `once` does one pass. It uses wg and ip and
# nothing else. Every message it writes is a fixed sentence: no line of the want file is ever echoed, since that file could be made
# to point at anything.
LINK = r'''#!/usr/bin/env bash
# Written by StorageForge: the end of the StorageForge network that the controller has (sfcontroller.py).
# Run as root, with CAP_NET_ADMIN and nothing else. The private key is made here and stays in $SF_WG_DIR.
# The preshared keys of the peers come from the controller, one file each in $IFACE.psk.d beside the want file (want version 2).
# Version 3 runs the path probe of the network on $IFACE (storageforge-path, carried below) with the configuration the controller
# writes beside the want file ($IFACE.path): it pings the peers over the tunnel, writes what it saw to $IFACE.path.json in the state
# folder, and points the endpoint of a peer at a relay for a pair whose caller this end is. A configuration that names another
# interface, or a file to read, is refused.
# Version 4 takes the lock of the web UI of the controller (uilock: u, o and g lines of a want file of version 4) and loads
# table inet storageforge_ui with nft in the network it runs in: the port of the UI answers on $IFACE to the addresses of the operator devices, to
# the break-glass addresses and on loopback, and to nobody else. It takes the table away at the deadline the u line carries unless the
# controller wrote that sequence number as confirmed, when $IFACE is not up, and when it is stopped before that confirm.
# Version 5 gives an unconfirmed table its deadline in the kernel as well (the element of its set armed times out then), so it stops
# acting at the deadline even when this link is killed outright, and reports the ports a DNAT rule here forwards and those the userland
# proxy of Docker holds, so that the controller offers the lock only where connections to the UI keep their source address.
# Version 5 routes on $IFACE, in the network it runs in (where the traffic of the controller leaves), each range a peer carries beyond the
# range of the network (a management subnet its gateway carries), and takes away a route on $IFACE that no peer carries any longer (a
# subnet taken away, or moved to another gateway). A range that overlaps a route here on another interface is not routed, and the report
# says so (rc lines); the routes held are ro lines.
# Version 5 carries the path probe that steers a pair with both ends behind NAT from this end too (learn lines, its slots counted
# without a clock, its direct path tried again on a backoff), and takes a new program put in place of its own file while it runs:
# once that file has stayed the same for a pass, belongs to the user it runs as and is writable by nobody else, and bash can read it,
# it stops its probe and runs the new program in its own place (exec: the same process, the interface and the table of the UI as they are).
# VERSION is the version of this link, which its report gives: a controller that finds none, or an older one, says to install it again.
set -u
VERSION=5
umask 077
IFACE=sf0
KEYS=${SF_WG_DIR:-/etc/wireguard}; WANT_DIR=${SF_WG_WANT:-/run/storageforge-sfnet/want}; STATE_DIR=${SF_WG_STATE:-/run/storageforge-sfnet/state}
EVERY=${SF_WG_EVERY:-5}
KEY=$KEYS/$IFACE.key; NEXT=$KEYS/$IFACE.key.next; MARK=$KEYS/$IFACE.storageforge
WANT=$WANT_DIR/$IFACE.want; STATE=$STATE_DIR/$IFACE.state; PSKS=$WANT_DIR/$IFACE.psk.d
REFS=$KEYS/$IFACE.psk.refs
TAB=$(printf "\t")
RE_KEY="^[A-Za-z0-9+/]{43}=\$"
RE_ADDR="^[0-9]{1,3}(\\.[0-9]{1,3}){3}/[0-9]{1,2}\$"
RE_ALLOWED="^[0-9]{1,3}(\\.[0-9]{1,3}){3}/[0-9]{1,2}(,[0-9]{1,3}(\\.[0-9]{1,3}){3}/[0-9]{1,2})*\$"
RE_ENDPOINT="^([A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?|\\[[0-9A-Fa-f:]{2,39}\\]):[0-9]{1,5}\$"
RE_NUM="^[0-9]{1,5}\$"
RE_REF="^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\$"
RE_PSK="^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\$"
RE_TIME="^[0-9]{1,12}\$"
RE_IP4="^[0-9]{1,3}(\\.[0-9]{1,3}){3}\$"
RE_IP6="^[0-9A-Fa-f]{0,4}(:[0-9A-Fa-f]{0,4}){2,7}\$"
declare -A REF_OF=()
declare -a CLASH=()
DIRTY=0
LASTX=""

up() { wg show "$IFACE" public-key >/dev/null 2>&1; }

# Which preshared key this link gave each peer, by the name the controller gave it, and when: a line each (the public key of the
# peer, the name, the time) in $REFS beside the private key. The report gives the name on the k line of the peer; the controller counts
# its end of a pair only on that: on what wg took here, never on what it asked for. Nothing in it is secret.
loadrefs() { local k r at; REF_OF=(); DIRTY=0
  [[ -f $REFS && ! -L $REFS ]] && (( $(stat -c %s "$REFS") <= 1048576 )) || return 0
  while IFS=$TAB read -r k r at; do
    [[ $k =~ $RE_KEY && $r =~ $RE_REF && $at =~ $RE_TIME ]] && REF_OF[$k]="$r$TAB$at"
  done <"$REFS"
}

# $1 a peer; $2 the name of the key it now holds, or nothing when it holds none of ours; $3 "set": wg was just handed it, so its
# time is now even under a name it had (a pair made again reuses its first name). Otherwise a name it already had keeps its time.
setref() { local was=${REF_OF[$1]-}
  if [[ -n ${2:-} ]]; then
    [[ ${3:-} != set && ${was%%"$TAB"*} == "$2" ]] && return 0
    REF_OF[$1]="$2$TAB$(date +%s)"
  else
    [[ -n $was ]] || return 0
    unset "REF_OF[$1]"
  fi
  DIRTY=1
}

keeprefs() { local k tmp=$REFS.tmp
  ((DIRTY)) && [[ -d $KEYS && -e $MARK ]] || return 0
  { for k in "${!REF_OF[@]}"; do printf "%s\t%s\n" "$k" "${REF_OF[$k]}"; done; } >"$tmp" 2>/dev/null && mv -f "$tmp" "$REFS" && DIRTY=0
}

# What the controller may read: public keys, addresses and times, in the lines a host scan prints. $1: what went wrong, if anything.
state() { local tmp=$STATE.tmp ours=0
  [[ -e $MARK ]] && ours=1
  keeprefs
  { printf "t\t%s\n" "$(date +%s)"
    printf "v\t%s\n" "$VERSION"
    [[ -n ${1:-} ]] && printf "x\t%s\n" "$1"
    if ((ours)) && up; then
      printf "i\t%s\t%s\t%s\n" "$IFACE" "$(wg show "$IFACE" public-key)" "$(wg show "$IFACE" listen-port)"
      wg show "$IFACE" endpoints | while IFS=$TAB read -r k v; do printf "e\t%s\t%s\t%s\n" "$IFACE" "$k" "$v"; done
      wg show "$IFACE" allowed-ips | while IFS=$TAB read -r k v; do printf "a\t%s\t%s\t%s\n" "$IFACE" "$k" "${v// /,}"; done
      wg show "$IFACE" latest-handshakes | while IFS=$TAB read -r k v; do printf "h\t%s\t%s\t%s\n" "$IFACE" "$k" "$v"; done
      # per peer whether a preshared key is set, never the key, and when it is one this link gave it, the name of that key and when
      wg show "$IFACE" preshared-keys | while IFS=$TAB read -r k v; do
        if [[ $v == "(none)" ]]; then printf "k\t%s\t%s\t0\n" "$IFACE" "$k"; else printf "k\t%s\t%s\t1%s\n" "$IFACE" "$k" "${REF_OF[$k]:+$TAB${REF_OF[$k]}}"; fi
      done
      [[ -s $NEXT ]] && printf "n\t%s\t%s\n" "$IFACE" "$(wg pubkey <"$NEXT")"
      ip -4 route show dev "$IFACE" 2>/dev/null | grep -v " proto kernel " | while read -r k v; do [[ $k =~ $RE_ADDR ]] && printf "ro\t%s\t%s\n" "$IFACE" "$k"; done
      for k in "${CLASH[@]}"; do printf "rc\t%s\t%s\n" "$IFACE" "$k"; done
    fi
    ui_report
  } >"$tmp" 2>/dev/null
  chmod 0644 "$tmp"; mv -f "$tmp" "$STATE"
}

stop() { LASTX=$1; state "$1"; return 1; }

# The preshared key a want line names, from its file beside the want file, into the variable psk. 1: there is no such key to read.
readpsk() { local f=$PSKS/$1; psk=""
  [[ -f $f && ! -L $f ]] && (( $(stat -c %s "$f") <= 128 )) || return 1
  IFS= read -r psk <"$f" || :
  [[ $psk =~ $RE_PSK ]] || { psk=""; return 1; }
}

# The routes (version 5). ip2n: a dotted address as a number; inside: whether a range lies within another.
ip2n() { local IFS=. a b c d; read -r a b c d <<<"$1"; echo $(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d )); }
inside() { local a=${1%/*} p=${1#*/} n=${2%/*} q=${2#*/} m
  ((10#$p >= 10#$q)) || return 1
  m=$(( 10#$q == 0 ? 0 : (0xFFFFFFFF << (32 - 10#$q)) & 0xFFFFFFFF ))
  (( ($(ip2n "$a") & m) == ($(ip2n "$n") & m) ))
}
routes_sync() { local own c dst rest; local -A keep=()
  CLASH=()
  own=$(ip -o -4 addr show dev "$IFACE" 2>/dev/null | while read -r _ _ _ v _; do printf "%s" "$v"; break; done)
  [[ $own =~ $RE_ADDR ]] || return 0
  for c in $(wg show "$IFACE" allowed-ips | cut -f2- | tr "\t\n" "  "); do
    [[ $c =~ $RE_ADDR ]] || continue
    inside "$c" "$own" && continue
    # a LAN this end is on, or a route it has elsewhere, keeps its own: the range is not taken into the tunnel
    if { ip -4 route show to match "$c"; ip -4 route show to root "$c"; } 2>/dev/null | grep -v "^default" | grep -vq " dev $IFACE\( \|$\)"; then
      CLASH+=("$c"); continue
    fi
    keep[$c]=1
    [[ -n $(ip -4 route show exact "$c" dev "$IFACE" 2>/dev/null) ]] || ip -4 route replace "$c" dev "$IFACE" 2>/dev/null || CLASH+=("$c")
  done
  while read -r dst rest; do
    [[ $dst =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || continue
    [[ $dst == */* ]] || dst=$dst/32
    [[ -n ${keep[$dst]+x} ]] || ip -4 route del "$dst" dev "$IFACE" 2>/dev/null
  done < <(ip -4 route show dev "$IFACE" 2>/dev/null | grep -v " proto kernel ")
  return 0
}

once() { local kind a b c d e n=0 address="" port="" remove=0 phase="" newkey="" have now allowed endpoint keepalive key ref psk nowpsk tmpd
  local -A peers=()
  LASTX=""
  install -d -m 0755 "$STATE_DIR" 2>/dev/null
  loadrefs
  command -v wg >/dev/null && command -v ip >/dev/null || { stop "this has no wg or no ip command"; return 1; }
  [[ -f $WANT && ! -L $WANT ]] || { state; return 0; }
  (( $(stat -c %s "$WANT") <= 1048576 )) || { stop "the want file is larger than it ever should be"; return 1; }
  while IFS=$TAB read -r kind a b c d e || [[ -n $kind ]]; do
    ((++n <= 5000)) || { stop "the want file has more lines than it ever should"; return 1; }
    case $kind in
      "") ;;
      v) [[ $a == 1 || $a == 2 || $a == 4 ]] || { stop "the want file is of a version this link does not know"; return 1; } ;;
      # the UI lock: checked here as ui_read checks it, which acts on it
      u) [[ $a =~ $RE_TIME && $b =~ $RE_TIME && $c =~ $RE_NUM ]] && [[ $d == - || $d == "$a" ]] || { stop "the UI lock line is not a sequence number, a deadline, a port and a confirm"; return 1; } ;;
      o) ip4ok "$a" || { stop "an operator line of the UI lock is not an address"; return 1; } ;;
      g) ip4ok "$a" || [[ $a =~ $RE_IP6 ]] || { stop "a break-glass line of the UI lock is not an address"; return 1; } ;;
      i) [[ $a == "$IFACE" && $b =~ $RE_ADDR && $c =~ $RE_NUM ]] && ((c >= 1 && c <= 65535)) || { stop "the interface line is not an address and a port"; return 1; }
         address=$b; port=$c ;;
      p) [[ $a =~ $RE_KEY ]] && [[ $b == - || $b =~ $RE_ALLOWED ]] && [[ $c == - || $c =~ $RE_ENDPOINT ]] && [[ $d == - || $d =~ $RE_NUM ]] && [[ -z $e || $e == - || $e =~ $RE_REF ]] || { stop "a peer line is not a key, addresses, a place to call, a keepalive and a preshared key"; return 1; }
         peers[$a]="$b $c $d ${e:--}" ;;
      r) [[ $a == prepare || $a == cancel ]] || [[ $a == switch && $b =~ $RE_KEY ]] || { stop "the rotation line is not prepare, switch with a key, or cancel"; return 1; }
         phase=$a; newkey=$b ;;
      x) [[ $a == "$IFACE" ]] || { stop "only $IFACE can be removed"; return 1; }
         remove=1 ;;
      *) stop "the want file has a line this link does not know"; return 1 ;;
    esac
  done <"$WANT"
  if ((remove)); then
    if [[ -e $MARK ]]; then ip link del "$IFACE" 2>/dev/null; rm -f "$KEY" "$NEXT" "$MARK" "$REFS"; REF_OF=(); fi
    state; return 0
  fi
  [[ -n $address ]] || { state; return 0; }
  if [[ ! -e $MARK ]] && { up || [[ -e $KEYS/$IFACE.conf ]]; }; then stop "$IFACE is here and StorageForge did not make it: it is left as it is"; return 1; fi
  if ! up && ip link show dev "$IFACE" >/dev/null 2>&1; then stop "$IFACE is here and is not a WireGuard interface: it is left as it is"; return 1; fi
  install -d -m 0700 "$KEYS" || { stop "the key folder cannot be made"; return 1; }
  if [[ ! -s $KEY ]]; then wg genkey >"$KEY" || { rm -f "$KEY"; stop "could not make a key"; return 1; }; fi
  : >"$MARK"
  up || ip link add "$IFACE" type wireguard 2>/dev/null || { stop "could not make $IFACE: the WireGuard module has to be loaded where this runs, and this needs NET_ADMIN"; return 1; }
  [[ $(wg show "$IFACE" public-key) == "$(wg pubkey <"$KEY")" ]] || wg set "$IFACE" private-key "$KEY" || { stop "could not give $IFACE its key"; return 1; }
  [[ $(wg show "$IFACE" listen-port) == "$port" ]] || wg set "$IFACE" listen-port "$port" || { stop "could not listen on that port"; return 1; }
  now=$(ip -o -4 addr show dev "$IFACE" | while read -r _ _ _ v _; do printf "%s" "$v"; break; done)
  if [[ $now != "$address" ]]; then ip addr flush dev "$IFACE"; ip addr add "$address" dev "$IFACE" || { stop "could not give $IFACE its address"; return 1; }; fi
  ip link set "$IFACE" up || { stop "could not bring $IFACE up"; return 1; }
  case $phase in
    prepare) if [[ ! -s $NEXT ]]; then wg genkey >"$NEXT" || rm -f "$NEXT"; fi ;;
    # only to the key the peers were given: any other next key stays where it is, unused
    switch) if [[ -s $NEXT && $(wg pubkey <"$NEXT") == "$newkey" ]]; then wg set "$IFACE" private-key "$NEXT" && mv -f "$NEXT" "$KEY"; fi ;;
    cancel) rm -f "$NEXT" ;;
  esac
  for have in $(wg show "$IFACE" peers); do
    [[ -n ${peers[$have]+x} ]] || wg set "$IFACE" peer "$have" remove
  done
  for have in "${!REF_OF[@]}"; do
    [[ -n ${peers[$have]+x} ]] || setref "$have" ""
  done
  for key in "${!peers[@]}"; do
    read -r allowed endpoint keepalive ref <<<"${peers[$key]}"
    [[ $allowed == - ]] && allowed=""
    psk=""; nowpsk=""
    if [[ $ref != - ]]; then
      readpsk "$ref" || { stop "a preshared key the controller named cannot be read here: the link needs the group of the controller"; return 1; }
      nowpsk=$(wg show "$IFACE" preshared-keys | while IFS=$TAB read -r k v; do [[ $k == "$key" ]] && printf "%s" "$v"; done)
    fi
    have=$(wg show "$IFACE" peers | grep -cxF "$key" || true)
    now=$(wg show "$IFACE" allowed-ips | while IFS=$TAB read -r k v; do [[ $k == "$key" ]] && printf "%s" "${v// /,}"; done)
    [[ $now == "(none)" ]] && now=""
    # a peer that is there with the right addresses (and preshared key) is left as it is: its endpoint moves as it roams. The key on
    # it is the one named, so that is the name it holds; with none named, whatever it held is left, and so is its name.
    if ((have)) && [[ $now == "$allowed" && $nowpsk == "$psk" ]]; then
      psk=""; nowpsk=""
      [[ $ref != - ]] && setref "$key" "$ref"
      continue
    fi
    nowpsk=""
    local -a more=(allowed-ips "$allowed")
    [[ $endpoint != - ]] && more+=(endpoint "$endpoint")
    [[ $keepalive != - && $keepalive != 0 ]] && more+=(persistent-keepalive "$keepalive")
    tmpd=""
    if [[ -n $psk ]]; then
      # wg reads the key from a file: one of its own, in a private folder removed straight after, so it is on no command line
      tmpd=$(mktemp -d) && (umask 077; printf "%s\n" "$psk" >"$tmpd/psk") || { psk=""; [[ -n $tmpd ]] && rm -rf "$tmpd"; stop "a preshared key could not be staged"; return 1; }
      more+=(preshared-key "$tmpd/psk")
    fi
    psk=""
    wg set "$IFACE" peer "$key" "${more[@]}"; d=$?
    [[ -n $tmpd ]] && rm -rf "$tmpd"
    # what wg holds for a peer it refused is not known: it holds no name of ours until a pass sets it
    ((d == 0)) || { setref "$key" ""; stop "a peer could not be set"; return 1; }
    if [[ $ref != - ]]; then setref "$key" "$ref" set; elif ((have == 0)); then setref "$key" ""; fi
  done
  routes_sync
  state
}

# The path probe: started with a configuration from the controller, given a new one by a copy (it reads it again each round), stopped
# when the controller takes it away. Its program is the one this link carries, never one the controller sends.
PWANT=$WANT_DIR/$IFACE.path; PSTATE=$STATE_DIR/$IFACE.path.json; PDIR=""; PPID_=""
probe_stop() { [[ -n $PPID_ ]] && kill "$PPID_" 2>/dev/null; PPID_=""; rm -f "$PSTATE"; }
probe_sync() { local n
  if [[ ! -f $PWANT || -L $PWANT ]] || (( $(stat -c %s "$PWANT") > @MAXPATH@ )); then probe_stop; return 0; fi
  # only this interface, the state where the link says, and no file of the host to read
  n=$(grep -c "^iface[[:space:]]" "$PWANT" || true)
  # a blank before a word, or a tab after it, is refused: the probe splits its lines on both, so either would slip past these checks
  if [[ $n != 1 ]] || ! grep -qxF "iface $IFACE" "$PWANT" || grep -q "^paths[[:space:]]" "$PWANT" || grep -q "^[[:space:]]" "$PWANT"; then probe_stop; return 0; fi
  if [[ -z $PDIR ]]; then
    PDIR=$(mktemp -d) || return 0
    # the probe as base64: its own text holds apostrophes, and none of it is read here
    printf "%s" "@AGENT_B64@" | base64 -d >"$PDIR/storageforge-path" || { rm -rf -- "$PDIR"; PDIR=; return 0; }
  fi
  cmp -s "$PWANT" "$PDIR/path.conf" || { cp -f "$PWANT" "$PDIR/path.conf.tmp" && mv -f "$PDIR/path.conf.tmp" "$PDIR/path.conf"; }
  if [[ -z $PPID_ ]] || ! kill -0 "$PPID_" 2>/dev/null; then
    STORAGEFORGE_PATH_CONF=$PDIR/path.conf STORAGEFORGE_PATH_STATE=$PSTATE STORAGEFORGE_PATH_FORCE=$PDIR/no-force \
      bash "$PDIR/storageforge-path" run >/dev/null 2>&1 &
    PPID_=$!
  fi
}

# The lock of the web UI of the controller (version 4). One table, inet storageforge_ui, which only this link writes: on the UI TCP
# port, in input and (for a port published to a container, as Docker DNATs it) in forward, loopback and established connections pass,
# then a new connection on $IFACE from an operator device address (each one remembered 15 minutes in the set seen, which the report
# gives: the controller takes a confirm only from an address it lists), then the break-glass addresses, and every other is dropped.
# Nothing but that port is touched: SSH, the UDP of WireGuard and the rest of this network are left as they are. The deadline of the u line
# is the only timer: before it, or once the controller wrote its sequence number as confirmed, the table is in place; after it,
# unconfirmed, it is taken away, and so it is while $IFACE is not up here (no operator could reach the UI over it). The last section
# taken is kept beside the key ($UIREC): a want file that cannot be read keeps a confirmed lock, and takes an unconfirmed one away at
# its deadline. Stopped before the confirm (TERM), it takes the table away; a confirmed one stays.
# The deadline is in the kernel too (version 5): the gate is reached only through the set armed, whose one element, the port, is given
# the time left to the deadline while the lock is unconfirmed. Killed outright (KILL, out of memory) before the confirm, the link takes
# nothing away, and the element times out at the deadline all the same: the table is left with nothing that sends to the gate, and
# the link takes it away when it is started again. The element of a confirmed lock has no timeout.
UI_TABLE=storageforge_ui; UIREC=$KEYS/$IFACE.uilock; UI_SUM=""; UI_SEQ=-; UI_STATE=off; UI_PORT=""
declare -a U_OPS=() U_BG4=() U_BG6=()
ip4ok() { local IFS=. o; local -a q
  [[ ${1:-} =~ $RE_IP4 ]] || return 1
  read -r -a q <<<"$1"
  for o in "${q[@]}"; do ((10#$o <= 255)) || return 1; done
}
ui_has() { command -v nft >/dev/null 2>&1 && nft list table inet "$UI_TABLE" >/dev/null 2>&1; }
ui_drop() { if ui_has; then nft delete table inet "$UI_TABLE" 2>/dev/null; fi; UI_SUM=""; }
# 0: a section, in U_*; 1: none in a want file this reads; 2: one this link does not take, or no want file to read
ui_read() { local kind a b c d e
  U_SEQ="" U_DL="" U_PORT="" U_OK="" U_OPS=() U_BG4=() U_BG6=()
  [[ -f $WANT && ! -L $WANT ]] && (( $(stat -c %s "$WANT") <= 1048576 )) || return 2
  while IFS=$TAB read -r kind a b c d e || [[ -n $kind ]]; do
    case $kind in
      u) [[ -z $U_SEQ && $a =~ $RE_TIME && $b =~ $RE_TIME && $c =~ $RE_NUM ]] && [[ $d == - || $d == "$a" ]] && ((10#$a >= 1 && 10#$c >= 1 && 10#$c <= 65535)) || return 2
         U_SEQ=$a U_DL=$b U_PORT=$c; [[ $d == - ]] || U_OK=1 ;;
      o) ip4ok "$a" && ((${#U_OPS[@]} < 512)) || return 2
         U_OPS+=("$a") ;;
      g) if ip4ok "$a"; then U_BG4+=("$a"); elif [[ $a =~ $RE_IP6 ]]; then U_BG6+=("$a"); else return 2; fi
         ((${#U_BG4[@]} + ${#U_BG6[@]} <= 64)) || return 2 ;;
    esac
  done <"$WANT"
  [[ -n $U_SEQ ]] || return 1
  ((${#U_OPS[@]})) || return 2
  return 0
}
# $1: the seconds left to the deadline, for an unconfirmed lock; the element of armed is given them as its timeout
ui_text() { local IFS=,
  printf "table inet %s {\n" "$UI_TABLE"
  if [[ -n $U_OK ]]; then printf "  set armed { type inet_service; elements = { %s } }\n" "$U_PORT"
  else printf "  set armed { type inet_service; flags timeout; elements = { %s timeout %ss } }\n" "$U_PORT" "${1:-1}"; fi
  printf "  set ops { type ipv4_addr; elements = { %s } }\n" "${U_OPS[*]}"
  if ((${#U_BG4[@]})); then printf "  set bg4 { type ipv4_addr; elements = { %s } }\n" "${U_BG4[*]}"; else printf "  set bg4 { type ipv4_addr; }\n"; fi
  if ((${#U_BG6[@]})); then printf "  set bg6 { type ipv6_addr; elements = { %s } }\n" "${U_BG6[*]}"; else printf "  set bg6 { type ipv6_addr; }\n"; fi
  printf "  set seen { type ipv4_addr; size 1024; flags dynamic,timeout; timeout 15m; }\n"
  printf "  chain gate {\n"
  printf "    iifname \"lo\" accept\n"
  printf "    ct state established,related accept\n"
  printf "    iifname \"%s\" ip saddr @ops update @seen { ip saddr } accept\n" "$IFACE"
  printf "    ip saddr @bg4 accept\n"
  printf "    ip6 saddr @bg6 accept\n"
  printf "    counter drop comment \"storageforge-ui\"\n"
  printf "  }\n"
  printf "  chain input {\n    type filter hook input priority -5; policy accept;\n    tcp dport @armed jump gate\n  }\n"
  printf "  chain forward {\n    type filter hook forward priority -5; policy accept;\n    meta l4proto tcp ct status dnat ct original proto-dst @armed jump gate\n  }\n"
  printf "}\n"
}
ui_load() { local text sum f left
  command -v nft >/dev/null 2>&1 || return 1
  # the same lock is not loaded again: the sum is of the table without the time left, which the kernel counts down by itself
  sum=$(ui_text 0 | cksum)
  [[ $sum == "$UI_SUM" ]] && ui_has && return 0
  left=$((10#$U_DL - $(date +%s))); ((left >= 1)) || left=1
  text=$(ui_text "$left")
  f=$(mktemp) || return 1
  # one transaction: the table made if it is not there, taken away and made again, so no moment is left without it
  { printf "table inet %s\ndelete table inet %s\n" "$UI_TABLE" "$UI_TABLE"; printf "%s\n" "$text"; } >"$f"
  if nft -f "$f" 2>/dev/null; then rm -f "$f"; UI_SUM=$sum; return 0; fi
  rm -f "$f"; return 1
}
ui_keep() { [[ -d $KEYS ]] || return 0; printf "%s\t%s\t%s\n" "$U_SEQ" "$U_DL" "${U_OK:-0}" >"$UIREC.tmp" 2>/dev/null && mv -f "$UIREC.tmp" "$UIREC"; }
ui_sync() { local now rc seq dl ok
  now=$(date +%s)
  ui_read; rc=$?
  if ((rc == 1)); then
    ui_drop; rm -f "$UIREC"; UI_SEQ=- UI_STATE=off; return 0
  fi
  if ((rc == 2)); then
    # nothing this link takes: what it took last decides, and never past its deadline unconfirmed
    if [[ -f $UIREC ]] && IFS=$TAB read -r seq dl ok <"$UIREC" && [[ $seq =~ $RE_TIME && $dl =~ $RE_TIME ]]; then
      UI_SEQ=$seq
      if [[ $ok == 1 ]] && ui_has && [[ -e $MARK ]] && up; then UI_STATE=locked
      elif ((now < 10#$dl)) && ui_has && [[ -e $MARK ]] && up; then UI_STATE=window
      else ui_drop; UI_STATE=$([[ $ok == 1 ]] && echo down || echo expired); fi
    else
      ui_drop; UI_SEQ=- UI_STATE=off
    fi
    return 0
  fi
  UI_SEQ=$U_SEQ
  ui_keep
  if [[ ! -e $MARK ]] || ! up; then ui_drop; UI_STATE=down; return 0; fi
  if [[ -z $U_OK ]] && ((now >= 10#$U_DL)); then ui_drop; UI_STATE=expired; return 0; fi
  if ui_load; then UI_STATE=$([[ -n $U_OK ]] && echo locked || echo window); else ui_drop; UI_STATE=failed; fi
}
# what the controller may read of it: the state, the operator addresses its table saw on the port of the UI, what it dropped, and which TCP
# ports anything listens on here, and (ui_paths) which a DNAT rule forwards and which the userland proxy of Docker holds. The controller offers
# the lock only where the port of its UI listens here or is forwarded here, and not where only the userland proxy carries it: in the
# stock Docker stack the front is the proxy container, in a network of its own, and the port is neither
ui_report() { local f sl local_ rem st rest
  printf "u\t%s\t%s\n" "$UI_SEQ" "$UI_STATE"
  if [[ $UI_STATE == window || $UI_STATE == locked ]]; then
    nft list set inet "$UI_TABLE" seen 2>/dev/null | grep -oE "([0-9]{1,3}\.){3}[0-9]{1,3}" | sort -u | head -n 1024 | while read -r f; do printf "us\t%s\n" "$f"; done
    f=$(nft list chain inet "$UI_TABLE" gate 2>/dev/null | grep "storageforge-ui" | grep -oE "packets [0-9]+" | head -n 1)
    [[ -n $f ]] && printf "ud\t%s\n" "${f#packets }"
  fi
  for f in /proc/net/tcp /proc/net/tcp6; do
    [[ -r $f ]] || continue
    while read -r sl local_ rem st rest; do
      [[ $st == 0A && ${local_##*:} =~ ^[0-9A-Fa-f]{4}$ ]] && printf "%d\n" "0x${local_##*:}"
    done <"$f"
  done | sort -un | head -n 64 | while read -r f; do printf "ul\t%s\n" "$f"; done
  ui_paths
}
# How connections reach the ports here other than to a socket of this network (version 5). uf PORT: a DNAT rule here forwards that TCP
# port (Docker publishes a port so; a connection keeps its source address, and the forward chain of the table sees it). uu PORT:
# the userland proxy of Docker (docker-proxy) holds that TCP port here; a connection it carries reaches the container from an address of Docker
# itself, so neither the table behind it nor the UI can tell an operator device from anyone else. Read from the ruleset and from the
# argument lists of the processes this sees, never from what they send.
ui_paths() { local p a0 port proto i; local -a av
  if command -v nft >/dev/null 2>&1; then
    nft list ruleset 2>/dev/null | grep -E "(^|[[:space:]])dnat([[:space:]]|$)" | grep -oE "tcp dport [0-9]{1,5}([^0-9]|$)" | grep -oE "[0-9]+" \
      | sort -un | head -n 64 | while read -r p; do printf "uf\t%s\n" "$p"; done
  fi
  for p in /proc/[0-9]*; do
    IFS= read -r -d "" a0 <"$p/cmdline" 2>/dev/null || continue
    [[ ${a0##*/} == docker-proxy ]] || continue
    mapfile -d "" -t av <"$p/cmdline" 2>/dev/null || continue
    port="" proto=""
    for ((i = 1; i + 1 < ${#av[@]}; i++)); do
      case ${av[i]} in -host-port) port=${av[i+1]} ;; -proto) proto=${av[i+1]} ;; esac
    done
    [[ $proto == tcp && $port =~ ^[0-9]{1,5}$ ]] && printf "%d\n" "$((10#$port))"
  done | sort -un | head -n 64 | while read -r p; do printf "uu\t%s\n" "$p"; done
}
ui_term() { [[ $UI_STATE == locked ]] || ui_drop; }

# In Docker this shares the network of the server container. When that container restarts alone, its network is made again and
# this is left in the old one, where only lo and the interface made here remain: stop, so that Docker starts this again in the new one.
alone() { local n; n=$(ip -o link show 2>/dev/null | grep -cvE "^[0-9]+: (lo|$IFACE)[:@]" || true); ((n == 0)); }

# A new program in place of the file of this one (an upgrade, put there as the docs say): run it here, in this process, once the file has
# stayed the same for a whole pass (it is not being written), is owned by this user with no write for anyone else, and bash reads
# it. The probe is stopped first, so the new one starts with the probe it carries; the interface, the keys and the table of the UI stay
# (exec runs no trap). A file that is none of that is left alone, and this goes on as it is. Off where $0 is no file (bash -c).
SELF_PROG=$(readlink -f -- "$0" 2>/dev/null); [[ -f $SELF_PROG ]] || SELF_PROG=""
self_stamp() { [[ -n $SELF_PROG ]] && stat -c "%d %i %s %Y" -- "$SELF_PROG" 2>/dev/null; }
SELF_AT=$(self_stamp); SELF_SEEN=$SELF_AT
self_new() { local now own
  [[ -n $SELF_PROG && -n $SELF_AT ]] || return 0
  now=$(self_stamp) || return 0
  if [[ $now == "$SELF_AT" || $now != "$SELF_SEEN" ]]; then SELF_SEEN=$now; return 0; fi
  own=$(stat -c "%u %a" -- "$SELF_PROG" 2>/dev/null) || return 0
  [[ ${own%% *} == "$(id -u)" && ! -L $SELF_PROG ]] && (( (8#${own##* } & 8#022) == 0 )) && bash -n -- "$SELF_PROG" 2>/dev/null \
    || { SELF_AT=$now; echo "storageforge-sfnet-link: a new program is in place of this one, and it is not taken: it is not of this user alone, or bash cannot read it" >&2; return 0; }
  echo "storageforge-sfnet-link: a new program is in place of this one: running it" >&2
  probe_stop; [[ -n $PDIR ]] && rm -rf -- "$PDIR"
  exec bash -- "$SELF_PROG" run
}

case ${1:-run} in
  once) once; rc=$?; ui_sync; state "$LASTX"; exit $rc ;;
  run) trap "probe_stop; ui_term; [[ -n \$PDIR ]] && rm -rf \"\$PDIR\"; exit 0" TERM INT
       while :; do
         if alone; then probe_stop; ui_term; echo "storageforge-sfnet-link: the network this was started in is gone: stopping, to be started again in the one the server has now" >&2; exit 1; fi
         if once && up; then probe_sync; else probe_stop; fi
         ui_sync; state "$LASTX"
         self_new
         sleep "$EVERY" & wait $!
       done ;;
  *) echo "usage: storageforge-sfnet-link run|once" >&2; exit 2 ;;
esac
'''.replace('@AGENT_B64@', base64.b64encode(ringpath.AGENT.encode()).decode()).replace('@MAXPATH@', str(MAX_PATH_CONF))
