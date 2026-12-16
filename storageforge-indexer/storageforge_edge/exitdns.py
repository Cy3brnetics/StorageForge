"""The exit as a nameserver: NSD, a public authoritative secondary of the domains whose DNS the exits serve (edgedns.py, hosting
exits), run by the exit as a child of its own, as its own uid (10006), on port 5300 inside the exit's container (published as 53).

    exit/dns.json   {version 1, primary: [the controller's edge network address, 5300], tsig: {name, algorithm, secret sealed to
                     this exit's seal key}, zones: [{name, secondary: an external secondary's address or null}]}

Each zone is transferred from the hidden primary over the edge network, signed with the exit's own TSIG key (HMAC-SHA256: a
recorded classical exception, dns-tsig), when the primary NOTIFYs it (taken from the primary's address only, on the edge network:
the tunnel is what vouches for it) and at the SOA's refresh. An external secondary named on the domain may transfer the zone from
the exit and is notified by it. NSD answers authoritatively for these zones and nothing else: no recursion, no version, no identity.

The internal domains (exit/internal.json) are not here: they are answered to remote devices only, by the client DNS (clientdns.py).
"""
from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import sys
from pathlib import Path

from . import dnsrecords as dr, seal

PORT = 5300
UID = 10006
FILE = 'dns.json'
TSIG_ALGORITHMS = ('hmac-sha256',)
# NSD (and Authelia, exit.Signin) runs under this, as the program's own uid. The exit's root has no CAP_KILL, so it cannot signal a
# process of another uid: it closes this one's stdin instead, and this (the same uid) stops the program. So it goes when the exit
# itself is gone, too. As a subreaper it also waits for what the program started (NSD's server processes outlive its main one by a
# moment), so the port is free when the exit's stop() returns.
SUPERVISE = '''
import ctypes, os, subprocess, sys, threading
ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)          # PR_SET_CHILD_SUBREAPER
child = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL)
def closed():
    while os.read(0, 4096):
        pass
    child.terminate()
    try:
        child.wait(10)
    except subprocess.TimeoutExpired:
        child.kill()
threading.Thread(target=closed, daemon=True).start()
code = child.wait()
while True:
    try:
        os.wait()
    except ChildProcessError:
        break
os._exit(code if code >= 0 else 128 - code)
'''


class DnsConfError(ValueError):
    pass


def parse(text: str | None) -> dict | None:
    """dns.json as the exit takes it, every value that reaches NSD's file checked; None for no file."""
    if not text:
        return None
    try:
        cfg = json.loads(text)
    except ValueError:
        raise DnsConfError('dns.json is not JSON') from None
    if not isinstance(cfg, dict) or set(cfg) != {'version', 'primary', 'tsig', 'zones'} or cfg['version'] != 1:
        raise DnsConfError('dns.json has exactly version (1), primary, tsig and zones')
    p = cfg['primary']
    try:
        addr = str(ipaddress.ip_address(p[0]))
        port = int(p[1])
    except (TypeError, ValueError, IndexError):
        raise DnsConfError('the primary is [address, port]') from None
    if not 1 <= port <= 65535:
        raise DnsConfError('the primary\'s port is 1 to 65535')
    t = cfg['tsig']
    if not isinstance(t, dict) or set(t) != {'name', 'algorithm', 'secret'} or t['algorithm'] not in TSIG_ALGORITHMS \
            or not isinstance(t['name'], str) or not dr.LABEL.fullmatch(t['name']):
        raise DnsConfError('the TSIG key is {name, algorithm hmac-sha256, secret sealed}')
    zones = cfg['zones']
    if not isinstance(zones, list) or len(zones) > 500:
        raise DnsConfError('zones is a list of at most 500')
    out = []
    for z in zones:
        if not isinstance(z, dict) or set(z) != {'name', 'secondary'}:
            raise DnsConfError('a zone is {name, secondary}')
        try:
            name = dr.zone_name(z['name'])
            sec = str(ipaddress.ip_address(z['secondary'])) if z['secondary'] else None
        except (dr.RecordError, ValueError):
            raise DnsConfError(f'{str(z.get("name"))[:80]}: not a zone, or its secondary not an address') from None
        out.append({'name': name, 'secondary': sec})
    return {'primary': (addr, port), 'tsig': t, 'zones': out}


def conf_text(cfg: dict, secret: str, zonesdir: str) -> str:
    """nsd.conf. secret: the TSIG secret, opened (base64)."""
    import base64
    try:
        if len(base64.b64decode(secret, validate=True)) < 16:
            raise ValueError
    except ValueError:
        raise DnsConfError('the TSIG secret is base64 of 16 bytes or more') from None
    a, port = cfg['primary']
    t = cfg['tsig']
    L = ['# the exit\'s nameserver, written by the exit from its bundle: secondary of these zones only',
         'server:', f'    ip-address: 0.0.0.0@{PORT}', f'    ip-address: ::0@{PORT}', f'    port: {PORT}', '    username: ""', '    chroot: ""',
         f'    zonesdir: "{zonesdir}"', f'    zonelistfile: "{zonesdir}/zone.list"', f'    xfrdfile: "{zonesdir}/xfrd.state"',
         f'    xfrdir: "{zonesdir}/xfr"', '    database: ""', '    pidfile: ""', '    hide-version: yes', '    hide-identity: yes',
         '    identity: ""', '    refuse-any: yes', '    verbosity: 1', '    do-ip6: yes', '    reuseport: no', '    server-count: 1',
         '    zonefiles-write: 3600', '    log-only-syslog: no',
         'remote-control:', '    control-enable: no',
         'key:', f'    name: "{t["name"]}"', f'    algorithm: {t["algorithm"]}', f'    secret: "{secret}"']
    for z in cfg['zones']:
        L += ['zone:', f'    name: "{z["name"]}"', f'    zonefile: "{z["name"]}.zone"',
              f'    allow-notify: {a} {t["name"]}', f'    request-xfr: {a}@{port} {t["name"]}', '    allow-axfr-fallback: yes']
        if z['secondary']:
            L += [f'    provide-xfr: {z["secondary"]} NOKEY', f'    notify: {z["secondary"]} NOKEY']
    return '\n'.join(L) + '\n'


def firewall_part(cfg: dict | None) -> dict | None:
    """What the exit's firewall opens for its nameserver: 5300 from anyone (published as 53), and on the edge interface NOTIFY in from
    the primary and the transfers out to it."""
    if not cfg:
        return None
    return {'port': PORT, 'primary': [cfg['primary'][0], cfg['primary'][1]]}


def _nsd_dir(path: Path, gid: int | None, mode: int) -> None:
    """A folder of NSD's, made when missing, left root's in group gid (None: not root, nothing to give) with mode. The exit's root
    has CAP_CHOWN but no DAC_OVERRIDE, DAC_READ_SEARCH or FOWNER, and a umask of 077, so the mode is set after the folder is made,
    and a folder an earlier exit gave to NSD (0700, which root may no longer enter) is first given back: chown needs only the
    parent, and chmod then root's ownership. The parent is root's alone to write, except zones/, where only xfr/ is made: that
    one is opened with O_NOFOLLOW, so a link NSD put there is refused, never followed."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except PermissionError:
        if gid is None:
            raise
        os.chown(path, 0, gid, follow_symlinks=False)
        fd = os.open(path, flags)
    try:
        if gid is not None:
            os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _nsd_conf(path: Path, text: str, gid: int | None) -> None:
    """nsd.conf, root's and readable by NSD's group only (it holds the TSIG secret), put in place whole."""
    tmp = path.with_name(f'.{path.name}.new')
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        if gid is not None:
            os.fchown(fd, 0, gid)
        os.fchmod(fd, 0o640)
        data = text.encode()
        while data:
            data = data[os.write(fd, data):]
    finally:
        os.close(fd)
    os.replace(tmp, path)


class Secondary:
    """NSD as a child of the exit, as uid 10006: started when the set in use makes the exit a nameserver, started again when its
    configuration changed or it stopped, stopped when the set has none."""

    def __init__(self, state: Path, run: Path, out=sys.stderr):
        self.state, self.run, self.out, self.proc, self.digest = Path(state), Path(run), out, None, None

    def zonesdir(self) -> Path:
        # on the run tmpfs, under the config's folder: the state folder is root's alone (0700) and NSD runs as its own user. A
        # secondary transfers its zones again when it starts, so nothing is lost with the tmpfs.
        return self.run / 'nsd' / 'zones'

    def stop(self) -> None:
        if self.proc:
            try:
                self.proc.stdin.close()
                self.proc.wait(15)
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(f'edge exit: nameserver: not stopped: {exc}', file=self.out)
        self.proc = None

    def sync(self, files: dict | None, seal_key: seal.SealKey | None, node: str | None) -> str | None:
        import hashlib
        import shutil
        text = (files or {}).get(FILE)
        if not text:
            if self.proc:
                self.stop()
                self.digest = None
                return 'nameserver: stopped (no domain in the set in use)'
            return None
        digest = hashlib.sha256(text.encode()).hexdigest()
        if digest == self.digest and self.proc and self.proc.poll() is None:
            return None
        nsd = shutil.which('nsd')
        if not nsd:
            return 'nameserver: there is no nsd here'
        self.stop()
        try:
            cfg = parse(text)
            if seal_key is None:
                raise DnsConfError('this exit has no seal key: its TSIG key cannot be opened')
            secret = seal_key.open(cfg['tsig']['secret'], f'dns-tsig:{node}').decode()
            uid = UID if os.geteuid() == 0 else None
            conf_dir, zd = self.run / 'nsd', self.zonesdir()
            # root's, in NSD's group, parents first: NSD reads its configuration and writes its zones (zonesdir, zone.list,
            # xfrd.state) and transfers (xfrdir) through the group, and root keeps the folders it has to enter again
            _nsd_dir(conf_dir, uid, 0o750)
            _nsd_dir(zd, uid, 0o770)
            _nsd_dir(zd / 'xfr', uid, 0o770)
            conf = conf_dir / 'nsd.conf'
            _nsd_conf(conf, conf_text(cfg, secret, str(zd)), uid)
        except (DnsConfError, seal.SealError, OSError) as exc:
            self.digest = None
            return f'nameserver: not started: {exc}'
        self.proc = subprocess.Popen([sys.executable, '-I', '-c', SUPERVISE, nsd, '-d', '-c', str(conf)], stdin=subprocess.PIPE,
                                     env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'},
                                     **({'user': uid, 'group': uid, 'extra_groups': []} if uid is not None else {}))
        self.digest = digest
        return f'nameserver: started for {", ".join(z["name"] for z in cfg["zones"])}'


# ── the internal domains, for the client DNS ────────────────────────
def parse_internal(text: str | None) -> dict:
    """{zone: [rrset]} of internal.json, each rrset checked again; {} for none."""
    if not text:
        return {}
    try:
        cfg = json.loads(text)
    except ValueError:
        raise DnsConfError('internal.json is not JSON') from None
    if not isinstance(cfg, dict) or set(cfg) != {'version', 'zones'} or cfg['version'] != 1 or not isinstance(cfg['zones'], dict):
        raise DnsConfError('internal.json has exactly version (1) and zones')
    out = {}
    for zone, rrs in list(cfg['zones'].items())[:200]:
        try:
            z = dr.zone_name(zone)
            out[z] = [dr.check_rrset(z, r['name'], r['type'], r['ttl'], r['values']) for r in rrs[:dr.MAX_RRSETS]]
        except (dr.RecordError, KeyError, TypeError) as exc:
            raise DnsConfError(f'internal.json: {zone}: {exc}') from None
    return out
