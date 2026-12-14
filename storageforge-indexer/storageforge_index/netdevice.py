"""Routers, switches and firewalls: what they are, reading them, and changing them with a way back.

A device has a row in `hosts` too, so the map, reach and exposure treat it as they treat any host: its reading lands in host_network and in a measurement of kind `infra`. It is
not scanned (it has no filesystem to walk) and takes no deploys: signed deploys are for hosts with sh and storageforge-run. Facts only devices have are a measurement of kind `device`.

Reading uses what the vault binds for `scan` to the device's address, or its stored credential. Changing uses the `deploy` binding: give a read-only account the first and an
administrator the second, and reading can't change anything. Every change goes report first, then apply, and on apply the DEVICE holds the way back: a timer on it reverts the change
unless StorageForge confirms it afterwards, so a change that cuts StorageForge off undoes itself, even if StorageForge is gone.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import shlex
import threading
import time
import uuid
from xml.etree import ElementTree

from . import cisco, exposure, openwrt, pfsense, readings, rostranspiler, routeros, security, snmp, traffic
from .db import Conn, loads
from .keyinstall import HOST
from .nettransport import DirectTransport, NetworkTransport, TelnetTransport
from .remote import RemoteError

_controller_ips = security.controller_ips

PLATFORMS = {'routeros': {'target': 'routeros', 'transport': 'direct', 'profile': 'routeros', 'label': 'MikroTik RouterOS', 'adapter': routeros},
             'openwrt': {'target': 'openwrt', 'transport': 'sh', 'profile': 'openwrt', 'label': 'OpenWrt', 'adapter': openwrt},
             'pfsense': {'target': 'pfsense', 'transport': 'sh', 'profile': 'pfsense', 'label': 'pfSense', 'adapter': pfsense},
             'opnsense': {'target': 'pfsense', 'transport': 'sh', 'profile': 'pfsense', 'label': 'OPNsense', 'adapter': pfsense},
             'cisco': {'target': 'cisco', 'transport': 'cli', 'profile': 'cisco', 'label': 'Cisco IOS', 'adapter': cisco},
             'snmp': {'target': 'snmp', 'transport': 'snmp', 'profile': 'snmp', 'label': 'SNMP (read-only)', 'adapter': None}}
TRANSPORTS = ('default', 'cli', 'telnet')
NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
USER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$')
READ_EVERY = 3600
READ_OFTEN = 300          # with traffic monitoring on
OFF_KEY = 'devices.read.off'
MIN_ROLLBACK, MAX_ROLLBACK, DEFAULT_ROLLBACK = 60, 3600, 180
CONFIRM_TRIES = 3
SNMP_AUTH, SNMP_PRIV = snmp.AUTH, snmp.PRIV
_lock = threading.Lock()


class DeviceError(ValueError):
    pass


# ── the registry ────────────────────────────────────────────────────
COLUMNS = ('device_id AS id, name, platform, address, port, transport, username, credential, legacy, wan_json AS wan, last_read_at, last_error, '
           'created_by, created_at, snmp_auth, snmp_priv')


def _row(d: dict) -> dict:
    d['legacy'] = bool(d['legacy'])
    d['wan'] = loads(d['wan']) if isinstance(d['wan'], str) else (d['wan'] or [])
    d['label'] = PLATFORMS.get(d['platform'], {}).get('label', d['platform'])
    d['encrypted'] = d['transport'] != 'telnet'
    return d


def list_devices(conn: Conn) -> list[dict]:
    return [_row(r) for r in conn.dicts(f'SELECT {COLUMNS} FROM network_devices ORDER BY name')]


def get(conn: Conn, name: str) -> dict:
    row = conn.one(f'SELECT {COLUMNS} FROM network_devices WHERE lower(name) = lower(:n)', {'n': str(name or '')})
    if not row:
        raise DeviceError(f'no device named {str(name or "")[:64]!r}')
    return _row(row)


def names(conn: Conn) -> dict:
    """{name: platform}: for what must treat a device differently from a host."""
    return dict(conn.all('SELECT name, platform FROM network_devices'))


def is_device(conn: Conn, host: str) -> bool:
    return bool(conn.scalar('SELECT count(*) FROM network_devices WHERE lower(name) = lower(:n)', {'n': host}))


def add(conn: Conn, body: dict, actor: str) -> dict:
    name, platform, address = str(body.get('name') or '').strip(), str(body.get('platform') or ''), str(body.get('address') or '').strip()
    if not NAME.fullmatch(name):
        raise DeviceError('a device name is letters, digits, dot, dash and underscore')
    if platform not in PLATFORMS:
        raise DeviceError('platform is one of ' + ', '.join(PLATFORMS))
    if not HOST.fullmatch(address) or address.startswith('-'):
        raise DeviceError('address must be a hostname or IP address')
    transport = str(body.get('transport') or 'default')
    if transport not in TRANSPORTS:
        raise DeviceError('transport is default, cli or telnet')
    default_port = 161 if platform == 'snmp' else (23 if transport == 'telnet' else 22)
    port = body.get('port') or default_port
    if not isinstance(port, int) or not 0 < port < 65536:
        raise DeviceError('port is a number from 1 to 65535')
    username = body.get('username')
    if username is not None and not USER.fullmatch(str(username)):
        raise DeviceError('that user name holds characters a login would not take')
    credential = body.get('credential') or None
    if transport == 'telnet' and not credential:
        raise DeviceError('Telnet has no keys: this device needs a stored credential')
    if credential:
        from . import secretstore
        held = secretstore.held_as(conn, str(credential))
        if held in ('secret', 'api'):         # the vault keeps all three kinds under one name space: a step's secret is never a device login
            raise DeviceError(f'{credential} is {secretstore._HELD[held]}, not a device credential: store a device credential under another name')
    snmp_auth, snmp_priv = body.get('snmp_auth') or None, body.get('snmp_priv') or None
    if (snmp_auth or snmp_priv) and platform != 'snmp':
        raise DeviceError('SNMP protocols are for a device read over SNMP')
    if snmp_auth is not None and snmp_auth not in SNMP_AUTH:
        raise DeviceError('SNMPv3 auth is one of ' + ', '.join(SNMP_AUTH))
    if snmp_priv is not None and snmp_priv not in SNMP_PRIV:
        raise DeviceError('SNMPv3 privacy is one of ' + ', '.join(SNMP_PRIV))
    wan = body.get('wan') or []
    if not isinstance(wan, list) or not all(isinstance(x, str) and rostranspiler.NAME.fullmatch(x) for x in wan):
        raise DeviceError('wan is a list of interface names')
    if conn.scalar('SELECT count(*) FROM hosts h WHERE lower(h.hostname) = lower(:n) AND NOT EXISTS (SELECT 1 FROM network_devices d WHERE lower(d.name) = lower(h.hostname))', {'n': name}):
        raise DeviceError(f'{name} is already a scanned host: pick another name')
    conn.execute("""INSERT INTO network_devices (name, platform, address, port, transport, username, credential, legacy, wan_json, created_by, created_at, snmp_auth, snmp_priv)
                    VALUES (:n, :pl, :a, :p, :t, :u, :c, :l, :w, :by, :at, :sa, :sp)
                    ON CONFLICT (name) DO UPDATE SET platform = excluded.platform, address = excluded.address, port = excluded.port, transport = excluded.transport,
                        username = excluded.username, credential = excluded.credential, legacy = excluded.legacy, wan_json = excluded.wan_json,
                        snmp_auth = excluded.snmp_auth, snmp_priv = excluded.snmp_priv""",
                 {'n': name, 'pl': platform, 'a': address, 'p': port, 't': transport, 'u': username, 'c': credential, 'l': 1 if body.get('legacy') else 0, 'w': json.dumps(wan), 'by': actor[:60], 'at': int(time.time()),
                  'sa': snmp_auth, 'sp': snmp_priv})
    return get(conn, name)


def remove(conn: Conn, name: str) -> dict:
    d = get(conn, name)
    with conn.tx():
        conn.execute('DELETE FROM network_devices WHERE device_id = :i', {'i': d['id']})
        conn.execute('DELETE FROM security_measurements WHERE host = :h AND kind IN (:a, :b)', {'h': d['name'], 'a': 'infra', 'b': 'device'})
        conn.execute("DELETE FROM graph_edges WHERE built_by = :b", {'b': f'infra:{d["name"]}'})
        conn.execute('DELETE FROM graph_nodes WHERE host = :h', {'h': d['name']})
        conn.execute('DELETE FROM hosts WHERE hostname = :h', {'h': d['name']})
        conn.execute('DELETE FROM traffic_samples WHERE host = :h', {'h': d['name']})      # else its last anomaly is shown for a device that is gone
        from .pqpolicy import forget_machine         # its SSH key exchange exception goes with it, never to a later device of that name
        ex = forget_machine(conn, 'device', d['name'], (d.get('address'),))
        hx = forget_machine(conn, 'host', d['name'])      # and the host row its readings made, should that have been given one
        ex = ex or hx                                      # the device's own is the one its removal reports
    return {'ok': True, 'name': d['name'], **({'kex_exception': ex} if ex else {})}


def warnings(conn: Conn) -> list[dict]:
    """What is worth telling someone about how a device is reached."""
    out = []
    for d in list_devices(conn):
        if not d['encrypted']:
            out.append({'device': d['name'], 'level': 'warn', 'text': f'{d["name"]} is managed over Telnet: everything, its password too, crosses the network in the clear'})
        if d['legacy']:
            out.append({'device': d['name'], 'level': 'note', 'text': f'{d["name"]} is reached with old SSH ciphers, which are broken'})
    return out


# ── a session ───────────────────────────────────────────────────────
@contextlib.contextmanager
def session(db, conn: Conn, d: dict, action: str = 'scan', timeout: int = 120):
    """Yields run(command) → text. action is `scan` to read and `deploy` to change: each comes with its own account, unless the device has one stored credential for both."""
    from .runner import ephemeral_agent, known_hosts_path
    from .vault import NoBinding, Vault
    spec = PLATFORMS[d['platform']]
    known = str(known_hosts_path())
    with Vault(db, conn).unlock() as v:
        secret = _release(v, d)
        user = d['username'] or (secret or {}).get('username')
        host, port = d['address'], d['port']
        if d['transport'] == 'telnet':
            t = TelnetTransport(host, user, secret['password'], profile=spec['profile'], port=port, enable_password=secret.get('enable'), command_timeout=timeout)
            try:
                if spec['profile'] == 'cisco':
                    t.enable(secret.get('enable'))
                    t.run('terminal length 0')
                yield t.run
            finally:
                t.close()
            return
        cli = spec['transport'] == 'cli' or d['transport'] == 'cli'
        with contextlib.ExitStack() as agent:
            if secret:
                from .hostkeys import require_confirmed
                require_confirmed(conn, host, port)         # whoever receives a password has the account, so a person has compared this key first
                t, run = _ssh(d, spec, cli, host, user, port, known, timeout, password=secret['password'], enable_password=secret.get('enable'))
            else:
                try:
                    b = v.resolve(host, action)
                except NoBinding as exc:
                    raise DeviceError(f'{d["name"]}: {exc}') from None
                sock = agent.enter_context(ephemeral_agent(v.decrypt_key(b.key_id, 'device'), ttl=max(600, timeout + 60)))
                who = d['username'] if action == 'scan' and d['username'] else b.user
                t, run = _ssh(d, spec, cli, host, who, b.port or port, known, timeout, agent_sock=sock)
            try:
                if secret and cli and spec['profile'] == 'cisco':     # enable only with a stored credential: key auth has no enable secret
                    t.enable(secret.get('enable'))
                yield run
            finally:
                t.close()


def _ssh(d: dict, spec: dict, cli: bool, host: str, user: str | None, port: int, known: str, timeout: int, **auth):
    """(transport, run) for a device over SSH. cli: NetworkTransport, for a device that only gives a shell; else DirectTransport,
    which runs the command it is given. auth: password and enable_password, or agent_sock. A password goes only to a pinned key."""
    if cli:
        t = NetworkTransport(host, user, profile=spec['profile'], port=port, known_hosts=known, legacy=d['legacy'], command_timeout=timeout,
                             subject=d.get('name'), **auth)
        return t, t.run
    auth.pop('enable_password', None)
    t = DirectTransport(host=host, user=_login(user, spec), port=port, known_hosts=known, isolated=True, strict='password' in auth, legacy=d['legacy'],
                        posix=spec['transport'] == 'sh', subject_type='device' if d.get('name') else None, subject=d.get('name'), **auth)
    return t, lambda c, timeout=timeout: t.run(c, timeout=timeout)


def _release(v, d: dict) -> dict | None:
    """The device's stored credential, released for this device and its platform and written up as such; None without one."""
    return v.credential(d['credential'], host=d.get('name') or d['address'], platform=d['platform']) if d['credential'] else None


def _login(user: str | None, spec: dict) -> str | None:
    from .nettransport import PROFILES
    return f'{user}{PROFILES[spec["profile"]].user_suffix}' if user else None


# ── reading ─────────────────────────────────────────────────────────
def read(db, conn: Conn, name: str, actor: str = 'system') -> dict:
    d = get(conn, name)
    try:
        if PLATFORMS[d['platform']]['transport'] == 'snmp':
            from .vault import Vault
            secret = None
            if d['credential']:
                with Vault(db, conn).unlock() as v:
                    secret = _release(v, d)         # platform is 'snmp', the only platform read over SNMP
            data = snmp.collect(d['address'], port=d['port'] or 161, secret=snmp_secret(d, secret))
        else:
            with session(db, conn, d, 'scan') as run:
                data = PLATFORMS[d['platform']]['adapter'].collect(run)
    except Exception as exc:
        text = str(exc)[:500]
        conn.execute('UPDATE network_devices SET last_error = :e WHERE device_id = :i', {'e': text, 'i': d['id']})
        return {'ok': False, 'device': d['name'], 'error': text}
    return store(db, conn, d, data)


def snmp_secret(d: dict, secret: dict | None) -> dict | None:
    """What snmp.collect reads a device with. No user is a v2c community (the credential's password, or public without one); a user
    is v3, with the password as the auth passphrase and enable as the privacy one. The device's own Read as names the user before
    the credential's, as it does for SSH, and the device says the protocols, since only the passphrases are secret."""
    if not secret:
        return None
    return {**secret, 'username': d.get('username') or secret.get('username'), 'auth_proto': d.get('snmp_auth') or 'SHA', 'priv_proto': d.get('snmp_priv') or 'AES'}


def store(db, conn: Conn, d: dict, data: dict) -> dict:
    """A reading, in every table a host's would be in. Keeps the last good reading of what this one couldn't read."""
    now = int(time.time())
    net, fw = data['net'], data['firewall']
    facts = data.get('facts') or {}
    if d.get('wan'):
        facts['wan'] = d['wan']
    infra = {'tools': [], 'firewall': fw, 'listeners': net.get('listeners') or [], 'storage_clients': [], 'libvirt': [], 'libvirt_networks': [], 'libvirt_pools': [], 'incus': [], 'lxc': [], 'proxmox': [], 'podman_rootless': [],
             'access': {'wireguard': [], 'tailscale': None, 'netbird': False, 'headscale': False, 'proxy_routes': [], 'units': []}, 'device': d['platform']}
    with conn.tx():
        conn.execute(f"""INSERT INTO hosts (hostname, ip_address, os_info, ssh_host, ssh_user, ssh_port, last_scanned_at) VALUES (:h, :ip, :os, :sh, :su, :sp, {db.ts(':t')})
                        ON CONFLICT (hostname) DO UPDATE SET ip_address = excluded.ip_address, os_info = excluded.os_info, ssh_host = excluded.ssh_host, ssh_user = excluded.ssh_user, ssh_port = excluded.ssh_port, last_scanned_at = excluded.last_scanned_at""",
                     {'h': d['name'], 'ip': d['address'], 'os': data.get('os'), 'sh': d['address'], 'su': d['username'], 'sp': d['port'], 't': now})
        hid = conn.scalar('SELECT host_id FROM hosts WHERE hostname = :h', {'h': d['name']})
        conn.execute('DELETE FROM host_network WHERE host_id = :h', {'h': hid})
        conn.execute('INSERT INTO host_network (host_id, data_json, scan_id, updated_at) VALUES (:h, :d, NULL, :t)', {'h': hid, 'd': json.dumps(net), 't': now})
        readings.save(conn, d['name'], 'infra', now, 'device', infra)
        readings.save(conn, d['name'], 'device', now, 'device', {**{k: v for k, v in facts.items() if k != 'counters'}, 'config': data.get('config')})
        conn.execute('UPDATE network_devices SET last_read_at = :t, last_error = NULL WHERE device_id = :i', {'t': now, 'i': d['id']})
    traffic.record(conn, d['name'], facts.get('counters') or [], now)
    from .graph import rebuild_host
    rebuild_host(db, conn, d['name'])
    return {'ok': True, 'device': d['name'], 'os': data.get('os'), 'identity': data.get('identity'), 'interfaces': len(net['interfaces']), 'routes': len(net['routes']), 'rules': len(fw['rules']), 'nat': len(fw['nat']), 'read_at': now, 'unreadable': net.get('unreadable') or []}


def facts_of(conn: Conn, name: str) -> dict | None:
    got = security.measurement(conn, name, 'device')
    if got and got.get('config'):
        clean = openwrt.strip_secrets(got['config'])
        if clean != got['config']:       # stored before keys were left out of it (SF-62): said without them now, and written back without them
            got['config'] = clean
            row = {k: v for k, v in got.items() if k not in ('measured_at', 'via', 'stale')}
            conn.execute("UPDATE security_measurements SET data_json = :d WHERE lower(host) = lower(:h) AND kind = 'device'", {'d': json.dumps(row), 'h': name})
    return got


def off_devices(conn: Conn) -> list[str]:
    from .alerts import get_setting
    return list(get_setting(conn, OFF_KEY) or [])


def tick(db) -> int:
    from . import errlog
    conn = db.connect()
    done = 0
    try:
        every = READ_OFTEN if traffic.enabled(conn) else READ_EVERY
        off, now = set(off_devices(conn)), int(time.time())
        for d in list_devices(conn):
            if d['name'] in off or (d['last_read_at'] and now - d['last_read_at'] < every):
                continue
            try:
                done += bool(read(db, conn, d['name'])['ok'])
            except Exception:
                errlog.trace()
    finally:
        conn.close()
    return done


# ── what routers forward ────────────────────────────────────────────
def wan_of(net: dict, facts: dict | None, wan: list | None = None) -> list[str]:
    """Which interfaces are outside: what the operator said, then what the device says, then wherever its default route goes."""
    if wan:
        return list(wan)
    if facts and facts.get('wan'):
        return list(facts['wan'])
    return sorted({r['dev'] for r in net.get('routes') or [] if r.get('dst') == 'default' and r.get('dev') and r.get('table', 'main') == 'main'})


def forwards(conn: Conn) -> list[dict]:
    """Every port forward on every device, with whether the router's forward rules let it through."""
    out = []
    for d in list_devices(conn):
        from . import inframeasure, netfacts
        net, m = netfacts.reading(conn, d['name']), inframeasure.reading(conn, d['name'])
        fw = (m or {}).get('firewall')
        if not net or not fw:
            continue
        out += exposure.forwards_of(d['name'], fw, wan_of(net, facts_of(conn, d['name']), d['wan']), net)
    return out


# ── what a change would do ──────────────────────────────────────────
def _openwrt_zones(facts: dict, stmts: list) -> dict:
    """{interface name used in a statement: fw4 zone}. A rule says eth1 or br-lan, and fw4 zones list UCI networks (`lan`), so each name is
    taken through the network config to the one network it carries. A name that carries none, or several, or whose network is in no
    zone, is refused: guessing would put the rule in the wrong zone."""
    by_network = {n: z['name'] for z in facts.get('zones') or [] for n in z.get('networks') or []}
    config = facts.get('config')
    if not config:
        return by_network                     # nothing read of the network config: the names can only be taken as networks
    uci = openwrt.parse_uci(config)
    networks = {k for k, r in uci.items() if r.get('.type') == 'interface'}
    carried: dict[str, set] = {}

    def words(v):
        return [w for x in (v if isinstance(v, list) else [v or '']) for w in str(x).split()]
    for k in networks:
        for dev in words(uci[k].get('device')) + words(uci[k].get('ifname')):
            carried.setdefault(dev, set()).add(k)
    for r in uci.values():
        if r.get('.type') == 'device' and r.get('name'):
            for port in words(r.get('ports')):
                carried.setdefault(port, set()).update(carried.get(r['name'], set()))
    zones = {}
    for st in stmts:
        if st.path not in (rostranspiler.FILTER, rostranspiler.NAT):
            continue
        for name in (st.get('in-interface'), st.get('out-interface')):
            if not name or name in zones:
                continue
            found = {name} if name in networks else carried.get(name, set())
            if len(found) != 1:
                raise DeviceError(f'{name} is not one UCI network on {facts.get("identity") or "this device"}: '
                                  + ('it carries none' if not found else f'it carries {", ".join(sorted(found))}') + '; name the network (for example lan) instead')
            zone = by_network.get(next(iter(found)))
            if zone is None:
                raise DeviceError(f'the network {next(iter(found))} behind {name} is in no firewall zone')
            zones[name] = zone
    return zones


def compile_for(conn: Conn, name: str, text: str, value_of=None, **options) -> dict:
    """value_of: how to read a vault secret the text names (a WireGuard peer's preshared-key=vault:<name>), given only when the change
    is applied. Without it the reference stays as it is, which a report shows hidden."""
    d = get(conn, name)
    stmts = rostranspiler.parse(text)
    if value_of is not None:
        stmts = rostranspiler.resolve(stmts, value_of)
    extra = {}
    facts = facts_of(conn, d['name']) or {}
    if d['platform'] == 'openwrt':
        extra['zones'] = _openwrt_zones(facts, stmts)
    return {**rostranspiler.emit(stmts, PLATFORMS[d['platform']]['target'], **{**extra, **options}), 'statements': [s.text() for s in stmts], 'device': d['name'], 'platform': d['platform']}


def cuts_off(conn: Conn, d: dict, stmts: list) -> dict | None:
    """Would this block SSH from where StorageForge comes in? Worked out from the rules already read, with the new ones appended, as RouterOS and fw4 would add them."""
    from . import inframeasure, netfacts
    service = services_cut(conn, d, stmts)
    if service is not None and (service['cuts'] is not False or all(s.path == SERVICE for s in stmts)):
        return service
    stmts = [s for s in stmts if s.path != SERVICE]
    if not stmts:
        return {'cuts': False, 'why': 'it changes no service StorageForge comes in on'}
    m, net = inframeasure.reading(conn, d['name']), netfacts.reading(conn, d['name'])
    fw = (m or {}).get('firewall')
    if not fw or not fw.get('readable') or not net:
        return {'cuts': None, 'why': 'its firewall has not been read'}
    # the new rules go on the device's own chain for each hook, or the answer is not known (rostranspiler.lay_on, which the planner's what-if uses too)
    added = rostranspiler.lay_on(fw, stmts)
    if any(r.get('chain') == 'input' for r in added['unplaced']):
        return {'cuts': None, 'why': f'the new rules have no chain to land in on this {d["platform"]} device'}
    mapped = added['rules']
    combined = {**fw, 'rules': sorted(fw['rules'] + mapped, key=lambda r: r.get('order') or 0)}
    iif = (exposure.iface_of(net, d['address']) or {}).get('name')
    src = next(iter(_controller_ips(conn, d['name'])), None)
    flow = {'proto': 'tcp', 'port': d['port'], 'iif': iif, 'daddr': d['address'], 'saddr': src, 'family': 'ip'}
    before, after = exposure.kernel_path(fw, 'input', flow), exposure.kernel_path(combined, 'input', flow)
    return {'cuts': before['verdict'] == 'accept' and after['verdict'] != 'accept', 'rule': after.get('rule')}


SERVICE = ('ip', 'service')


def _session_source(conn: Conn, d: dict) -> tuple[str | None, str]:
    """(the address StorageForge's own session comes from as the device sees it, how that is known): the LAN address of the gateway
    that carries the device's management subnet, when it is on one (the gateway masquerades what it forwards), else the controller's own."""
    from . import mgmtgw, sfnet, sfnetwork
    network = sfnetwork.load(conn)
    try:
        ip = ipaddress.ip_address(str(d['address']))
    except ValueError:
        ip = None
    for rec in sfnet.mgmt_subnets(network or {'members': []}) if network else []:
        if ip is not None and rec['carried'] and ip in ipaddress.ip_network(rec['subnet']):
            lan = mgmtgw.lan_address(conn, network, rec['active'], rec['subnet'])
            got = lan[0] if lan else (rec.get('lan') or {}).get(rec['active'])
            return got, f'through the gateway {rec["active"]}'
    return next(iter(_controller_ips(conn, d['name'])), None), 'the controller'


def services_cut(conn: Conn, d: dict, stmts: list) -> dict | None:
    """Would a change to /ip service shut StorageForge's own session out? None when the change sets no service StorageForge comes in
    on (SSH, or telnet for a device read over telnet). A service set with address= lets in those addresses alone, so the session's
    source must be one of them."""
    mine = 'telnet' if d.get('transport') == 'telnet' else 'ssh'
    sets = [s for s in stmts if s.path == SERVICE and s.get('numbers') == mine]
    if not sets:
        return None
    last = sets[-1]
    if last.get('disabled') in ('yes', 'true'):
        return {'cuts': True, 'why': f'it turns {mine} off, which StorageForge reaches the device on'}
    if 'address' not in last.attrs or last['address'] == '':
        return {'cuts': False, 'why': f'{mine} stays open to every address'}
    src, how = _session_source(conn, d)
    if src is None:
        return {'cuts': None, 'why': f'where StorageForge comes from ({how}) is not known'}
    nets = [ipaddress.ip_network(a, strict=False) for a in last['address'].split(',') if a]
    inside = any(ipaddress.ip_address(src) in n for n in nets if n.version == ipaddress.ip_address(src).version)
    return {'cuts': not inside, 'why': f'StorageForge comes in {how}, from {src}: ' + ('let in' if inside else f'not one of {last["address"]}')}


def service_from(db, conn: Conn, name: str, actor: str, breakglass=(), services=None) -> dict:
    """ros-service-from: a report (as report() makes one) of the change that lets each administration service of a RouterOS device
    (winbox, api, api-ssl, www, www-ssl, ssh) in from its management subnet's gateways alone, and the break-glass addresses given.
    Applied as any change is: the backup and the router's own timer first, and a device that does not answer a new connection
    afterwards goes back when the timer runs out (apply())."""
    from . import mgmtgw, sfnet
    d = get(conn, name)
    if d['platform'] != 'routeros':
        raise DeviceError('ros-service-from is for a RouterOS device: other platforms have no /ip service')
    if isinstance(breakglass, str):
        breakglass = [x for x in re.split(r'[\s,]+', breakglass) if x]
    if not isinstance(breakglass, (list, tuple)) or len(breakglass) > mgmtgw.MAX_BREAKGLASS:
        raise DeviceError(f'break-glass is a list of at most {mgmtgw.MAX_BREAKGLASS} addresses')
    try:
        got = mgmtgw.service_addresses(conn, d['address'], breakglass)
        text = mgmtgw.service_text(got['addresses'], tuple(services) if services else mgmtgw.SERVICES)
    except (sfnet.NetworkError, LookupError) as exc:
        raise DeviceError(str(exc)) from None
    out = report(db, conn, d['name'], text, actor)
    return {**out, 'source': text, 'subnet': got['subnet'], 'gateways': got['gateways'], 'addresses': got['addresses']}


def report(db, conn: Conn, name: str, text: str, actor: str) -> dict:
    """The report half: what it compiles to, what it can't express, and whether it cuts StorageForge off. Saved, so an apply applies exactly this. Reads nothing new from the device."""
    d = get(conn, name)
    stmts = rostranspiler.parse(text)
    if not stmts:
        raise DeviceError('nothing to do')
    compiled = compile_for(conn, name, text)
    if d['platform'] == 'routeros':
        from . import inframeasure
        fw = (inframeasure.reading(conn, d['name']) or {}).get('firewall')
        if fw and fw.get('readable'):
            compiled['notes'] = compiled['notes'] + rostranspiler.shadowed_notes(fw.get('rules') or [], stmts)
    compiled['notes'] = compiled['notes'] + rostranspiler.psk_notes(stmts)
    from . import secretstore
    for ref in rostranspiler.vault_refs(stmts):
        if not secretstore.meta(conn, ref):
            compiled['unsupported'] = compiled['unsupported'] + [{'line': 0, 'statement': f'preshared-key=vault:{ref}',
                                                                  'why': f'the vault holds no secret named {ref}: there is no preshared key to send'}]
    risk = cuts_off(conn, d, stmts)
    now = int(time.time())
    result = {'statements': compiled['statements'], 'native': _redacted(compiled, stmts), 'unsupported': compiled['unsupported'], 'notes': compiled['notes'], 'cuts_off': risk, 'platform': d['platform']}
    secret = bool(rostranspiler.secrets_of(stmts))
    cid = conn.scalar("""INSERT INTO network_changes (device, dsl, source, report_json, status, actor, created_at) VALUES (:d, :s, :src, :r, 'reported', :a, :t) RETURNING change_id""",
                      {'d': d['name'], 's': json.dumps(compiled['statements']), 'src': None if secret else text, 'r': json.dumps(result), 'a': actor[:60], 't': now})
    if secret:           # a private key is never written down in the clear: this report only lasts as long as this process
        _SOURCES[cid] = text
    return {'id': cid, 'device': d['name'], **result, 'can_apply': not compiled['unsupported']}


_SOURCES: dict = {}


def _vault_values(db, conn: Conn, d: dict, text: str):
    """The preshared keys a change names, read from the vault for this device's wg-peer use and nothing else, before anything is
    planted on it: one the vault will not give back, or whose value is not a key this device takes, stops the apply with nothing
    changed, and none of them is recorded as sent. None when it names none."""
    from . import secretstore
    from .vault import Vault, VaultError
    stmts = rostranspiler.parse(text)
    refs = rostranspiler.vault_refs(stmts)
    if not refs:
        return None
    got = {}
    try:
        with Vault(db, conn).unlock() as v:
            for ref in refs:
                got[ref] = v.credential(ref, host=d['name'], step='wg-peer')['password']
            for ref in refs:
                why = rostranspiler.vault_key_why(stmts, ref, got[ref], PLATFORMS[d['platform']]['target'])
                if why:
                    got.clear()
                    raise DeviceError(why)
            for ref in refs:
                secretstore.delivered(conn, ref, d['name'], 'wg-peer', 'plan')
    except VaultError as exc:
        got.clear()
        raise DeviceError(f'the preshared key could not be read from the vault, so nothing was changed: {exc}') from None
    return got.__getitem__


def _redacted(compiled: dict, stmts: list) -> str:
    return rostranspiler.redact_text(compiled['text'], stmts)


def change(conn: Conn, cid: int) -> dict:
    rows = conn.all('SELECT change_id, device, dsl, report_json, status, actor, created_at, applied_at, rollback_at, finished_at, output FROM network_changes WHERE change_id = :i', {'i': cid})
    if not rows:
        raise DeviceError('no such change')
    r = rows[0]
    return {'id': r[0], 'device': r[1], 'statements': loads(r[2]) if isinstance(r[2], str) else r[2], 'report': loads(r[3]) if isinstance(r[3], str) else r[3], 'status': r[4], 'actor': r[5], 'created_at': r[6], 'applied_at': r[7], 'rollback_at': r[8], 'finished_at': r[9], 'output': r[10]}


def changes_of(conn: Conn, device: str | None = None, limit: int = 50) -> list[dict]:
    rows = conn.all('SELECT change_id FROM network_changes ' + ('WHERE device = :d ' if device else '') + 'ORDER BY change_id DESC LIMIT :l', {'d': device, 'l': limit} if device else {'l': limit})
    return [change(conn, r[0]) for r in rows]


def _set(conn: Conn, cid: int, **f):
    keys = ', '.join(f'{k} = :{k}' for k in f)
    conn.execute(f'UPDATE network_changes SET {keys} WHERE change_id = :id', {**f, 'id': cid})


# ── applying, per platform. Each plants the way back on the device first ──
class RouterOsApply:
    """A backup, then a scheduler on the router that loads it when the time is up, which reboots the router into what it had. Confirming removes the scheduler."""

    def __init__(self, cid: int):
        self.tag = f'sf-{cid}'

    # the words RouterOS puts in the text of a command it refused: it still exits 0 (SF-61)
    REFUSED = re.compile(r'(?:failure|bad command|syntax error|expected|invalid value|not enough permissions|no such item|input does not match)')

    def plant(self, run, secs: int):
        """Every answer is read (SF-61): a backup that was not saved or a scheduler that is not there raises, so the change does not go on with no way back."""
        out = []
        try:
            out.append(self._ask(run, f'/system/backup/save name={self.tag} dont-encrypt=yes', 'save the backup'))
            run(f'/system/scheduler/remove [find name={self.tag}]')       # an old one of this name; if it stays, the add below is refused
            out.append(self._ask(run, f'/system/scheduler/add name={self.tag} interval={secs}s on-event="/system/backup/load name={self.tag} password=\\"\\""', 'add the scheduler'))
            got = run(f'/system/scheduler/print count-only where name={self.tag}')
            if not re.search(r'\b[1-9][0-9]*\b', got or '') or self.REFUSED.search(got or ''):
                raise DeviceError(f'could not plant the rollback: the timer is not on the router (read back: {(got or "").strip()[:100] or "nothing"}). Nothing was changed')
            out.append(got)
        except Exception:
            try:       # a timer that may be half there must not load a backup later with nobody told
                run(f'/system/scheduler/remove [find name={self.tag}]')
            except Exception:       # the session may be what failed
                pass
            raise
        return out

    def _ask(self, run, command: str, what: str) -> str:
        got = run(command)
        if self.REFUSED.search(got or ''):
            raise DeviceError(f'could not plant the rollback: the router could not {what}: {got.strip()[:200]}. Nothing was changed')
        return got

    def apply(self, run, compiled: dict) -> list[str]:
        out = []
        lines = [line for line in compiled['text'].splitlines() if line.strip()]
        if any(re.search(r'\bplace-before=\d+\b', line) for line in lines):
            out.append(run('/ip firewall filter print terse without-paging'))
        for line in lines:
            cmd = re.sub(r'\bplace-before=([A-Za-z0-9._:-]+)\b',
                         lambda m: m.group(0) if (m.group(1).isdigit() or re.fullmatch(r'\*[0-9A-Fa-f]+', m.group(1))) else f'place-before=[find comment="{m.group(1)}"]',
                         line)
            got = run(cmd)
            if self.REFUSED.search(got or ''):
                # the error is saved with the change and shown to the user: a private key in the line must not go with it
                said = re.sub(r'\b(' + '|'.join(map(re.escape, rostranspiler.SECRET_ATTRS)) + r')=("[^"]*"|\S+)', r'\1=***', line)
                raise DeviceError(f'the router refused `{said[:120]}`: {got.strip()[:200]}')
            out.append(got)
        return out

    def confirm(self, run):
        run(f'/system/scheduler/remove [find name={self.tag}]')
        run(f'/file/remove [find name="{self.tag}.backup"]')

    def alive(self, run):
        return 'ok' in run(':put ok', timeout=20)


class _ShellTimerApply:
    """A device with a POSIX shell: plant() saves its config in a private folder and starts a background back.sh that puts it back and reloads when
    the time is up. A subclass says how to save, restore and start back.sh; the hooks read self.dir when the script is built, not when the applier is made."""

    def _snapshot(self) -> str:
        """The lines that copy the config into self.dir."""
        raise NotImplementedError

    def _restore(self) -> str:
        """The lines back.sh runs after its sleep: put the copy back and reload."""
        raise NotImplementedError

    def _launch(self) -> str:
        """The lines that start back.sh in the background and leave its pid in self.dir/pid."""
        raise NotImplementedError

    def plant(self, run, secs: int):
        # set -e: a step that fails ends the script. Without it the line that starts back.sh ran after a failed mkdir or cp as well, and said "planted" (SF-55)
        script = f"""set -e
mkdir -m 700 {self.dir}
{self._snapshot()}
cat > {self.dir}/back.sh <<'SFEOF'
#!/bin/sh
sleep {int(secs)}
{self._restore()}
touch {self.dir}/rolled
SFEOF
chmod +x {self.dir}/back.sh
{self._launch()}
echo planted"""
        got = run(script)
        if 'planted' not in got:
            raise DeviceError(f'could not plant the rollback: {got[:200]}')
        return [got]

    def alive(self, run):
        return 'ok' in run('echo ok', timeout=20)


class OpenWrtApply(_ShellTimerApply):
    """A copy of /etc/config and a background shell that puts it back and reloads when the time is up. Confirming kills it."""

    def __init__(self, cid: int):
        # the name is the change's number, so a confirm finds it again without a stored name. It is made with mkdir and no -p, mode 700 (SF-55): anything already
        # there, a folder or a link another account made first, makes the plant fail, so back.sh is never put in, or run from, a place someone else can write to
        self.dir = f'/tmp/sf-{cid}'

    def _snapshot(self) -> str:
        return f'mkdir {self.dir}/config\ncp -a /etc/config/. {self.dir}/config/'

    def _restore(self) -> str:
        return f'cp -a {self.dir}/config/. /etc/config/\n/etc/init.d/network reload; /etc/init.d/firewall restart; /etc/init.d/dropbear restart'

    def _launch(self) -> str:
        return f'start-stop-daemon -S -b -m -p {self.dir}/pid -x {self.dir}/back.sh'

    def apply(self, run, compiled: dict) -> list[str]:
        script = 'set -e\n' + compiled['text'] + "\n(sleep 1; /etc/init.d/network reload; /etc/init.d/firewall restart) >/dev/null 2>&1 &\necho applied\n"
        got = run(script)
        if 'applied' not in got:
            # uci keeps what was set but not yet committed in /tmp/.uci, and the next commit on the router would write it out: drop it
            for pkg in sorted(set(re.findall(r'^uci commit (\w+)', compiled['text'], re.M))):
                run(f'uci revert {pkg}')
            raise DeviceError(f'the router refused it: {got[-300:]}')
        return [got]

    def confirm(self, run):
        run(f'[ -f {self.dir}/pid ] && kill $(cat {self.dir}/pid) 2>/dev/null; pkill -f "{self.dir}/back.sh" 2>/dev/null; rm -rf {self.dir}; true')


class PfApply(_ShellTimerApply):
    """A copy of config.xml and a background shell that restores it and reloads the filter when the time is up. The fragments go into the XML here, not on the device, and go back whole."""

    # pfSense keeps config.xml under /cf/conf and its reload in /etc; OPNsense has neither, and keeps them in /conf and /usr/local/etc.
    # Found on a real OPNsense 26.7 in the lab, where the pfSense paths alone meant no change could be planted
    CONF = 'c=/cf/conf/config.xml; [ -f "$c" ] || c=/conf/config.xml'
    RELOAD = ('if [ -x /etc/rc.filter_configure ]; then /etc/rc.filter_configure; elif [ -x /usr/local/etc/rc.filter_configure ]; then /usr/local/etc/rc.filter_configure; '
              'else configctl filter reload; fi')

    def __init__(self, cid: int):
        self.dir = f'/tmp/sf-{cid}'      # made with mkdir and no -p, mode 700, for the reason given at OpenWrtApply (SF-55)

    def _snapshot(self) -> str:
        return f'{self.CONF}\ncp "$c" {self.dir}/config.xml'

    def _restore(self) -> str:
        return f'{self.CONF}\ncp {self.dir}/config.xml "$c"; rm -f /tmp/config.cache\n{self.RELOAD}'

    def _launch(self) -> str:
        return f'nohup {self.dir}/back.sh >/dev/null 2>&1 &\necho $! > {self.dir}/pid'

    def apply(self, run, compiled: dict) -> list[str]:
        import base64
        merged = merge_config(run(f'{self.CONF}; cat "$c"'), compiled['files'])
        blob = base64.b64encode(merged.encode()).decode()
        # `applied` only when the file is in place and the reload ran: it used to be said whatever happened
        got = run(f"{self.CONF}; {{ printf %s {shlex.quote(blob)} | b64decode -r > {self.dir}/new.xml 2>/dev/null || printf %s {shlex.quote(blob)} | openssl base64 -d -A > {self.dir}/new.xml; }} "
                  f"&& [ -s {self.dir}/new.xml ] && cp {self.dir}/new.xml \"$c\" && rm -f /tmp/config.cache && {{ {self.RELOAD}; }} && echo applied")
        if 'applied' not in got:
            raise DeviceError(f'the firewall refused it: {got[-300:]}')
        return [got]

    def confirm(self, run):
        run(f'[ -f {self.dir}/pid ] && kill $(cat {self.dir}/pid) 2>/dev/null; rm -rf {self.dir}; true')


def merge_config(xml: str, fragments: dict) -> str:
    """Puts the new rules at the end of their sections. Anything else in config.xml goes back as it came."""
    root = pfsense.load_xml(xml)
    for section, text in (fragments or {}).items():
        if section == 'aliases' and root.tag == 'opnsense':
            # OPNsense reads aliases only from its own model, where each has a uuid, `content` for its addresses, and is off unless enabled
            parent = root
            for tag in ('OPNsense', 'Firewall', 'Alias', 'aliases'):
                parent = parent.find(tag) if parent.find(tag) is not None else ElementTree.SubElement(parent, tag)
            for node in ElementTree.fromstring(f'<x>{text}</x>'):
                alias = ElementTree.SubElement(parent, 'alias', {'uuid': str(uuid.uuid4())})
                for tag, value in (('enabled', '1'), ('name', node.findtext('name')), ('type', node.findtext('type')), ('content', '\n'.join((node.findtext('address') or '').split())),
                                   ('description', node.findtext('descr') or '')):
                    ElementTree.SubElement(alias, tag).text = value
            continue
        if section == 'dnsserver':
            parent = root.find('system')
            for node in ElementTree.fromstring(f'<x>{text}</x>'):
                parent.append(node)
            continue
        parent = root.find(section)
        if parent is None:
            parent = ElementTree.SubElement(root, section)
        for node in ElementTree.fromstring(f'<x>{text}</x>'):
            parent.append(node)
    return ElementTree.tostring(root, encoding='unicode')


class CiscoApply:
    """IOS holds the timer itself: `configure terminal revert timer` reverts unless `configure confirm` comes. Needs an archive path, which this sets."""

    def __init__(self, cid: int):
        self.cid = cid

    def plant(self, run, secs: int):
        minutes = max(1, secs // 60)
        out = [run('configure terminal'), run('archive'), run('path flash:sf-archive'), run('end')]
        got = run(f'configure terminal revert timer {minutes}')
        if cisco.ERROR.search(got or ''):
            raise DeviceError(f'this IOS has no revert timer: {got.strip()[:200]}. Nothing was changed')
        return [*out, got]

    def apply(self, run, compiled: dict) -> list[str]:
        out = []
        for line in compiled['text'].splitlines():
            if line.strip():
                got = run(line)
                if cisco.ERROR.search(got or ''):
                    raise DeviceError(f'IOS refused `{line[:120]}`: {got.strip()[:200]}')
                out.append(got)
        out.append(run('end'))
        return out

    def confirm(self, run):
        run('configure confirm')

    def alive(self, run):
        return bool(run('show clock', timeout=20) is not None)


APPLIERS = {'routeros': RouterOsApply, 'openwrt': OpenWrtApply, 'pfsense': PfApply, 'opnsense': PfApply, 'cisco': CiscoApply}


def apply(db, conn: Conn, cid: int, actor: str, rollback: int = DEFAULT_ROLLBACK, hold: bool = False, wait: bool = False) -> dict:
    """Plants the way back, applies, then in the background checks the device still answers and confirms. hold: leave the confirming to a person, who has until the timer runs out."""
    c = change(conn, cid)
    if c['status'] != 'reported':
        raise DeviceError(f'this change is {c["status"]}: report it again')
    if c['report'].get('unsupported'):
        raise DeviceError('this target can\'t express all of it: see `unsupported`')
    text = _SOURCES.get(cid) or conn.scalar('SELECT source FROM network_changes WHERE change_id = :i', {'i': cid})
    if text is None:
        raise DeviceError('this report held a secret, and is from before the last restart: report it again')
    if not isinstance(rollback, int) or not MIN_ROLLBACK <= rollback <= MAX_ROLLBACK:
        raise DeviceError(f'the rollback timer is {MIN_ROLLBACK} to {MAX_ROLLBACK} seconds')
    d = get(conn, c['device'])
    value_of = _vault_values(db, conn, d, text)
    compiled = compile_for(conn, d['name'], text, value_of=value_of)
    # a key the change carries (a private key, a preshared key put back from the vault) is not written into the change's output,
    # whatever a refusal quotes of what was sent
    stmts = rostranspiler.parse(text)
    held = rostranspiler.secrets_of(rostranspiler.resolve(stmts, value_of) if value_of else stmts)

    def hide(said: str) -> str:
        for v in held:
            said = said.replace(v, '<hidden>')
        return said
    applier = APPLIERS[d['platform']](cid)
    now = int(time.time())
    _set(conn, cid, status='applying', applied_at=now, rollback_at=now + rollback, actor=actor[:60])
    planted = False
    try:
        with session(db, conn, d, 'deploy') as run:
            applier.plant(run, rollback)
            planted = True
            try:
                applier.apply(run, compiled)
            except Exception as exc:
                # a refusal part-way: the timer stays set, and takes it back to the start
                _set(conn, cid, status='rolling-back', output=hide(str(exc))[:2000])
                _SOURCES.pop(cid, None)
                conn.execute('UPDATE network_changes SET source = NULL WHERE change_id = :i', {'i': cid})
                # nobody else will say when the timer has done its work
                threading.Thread(target=_settle, args=(db, cid, rollback, True), daemon=True).start()
                return {'ok': False, 'id': cid, 'status': 'rolling-back', 'error': hide(str(exc))[:500]}
    except (RemoteError, DeviceError, OSError) as exc:
        if not planted:       # no way back on the device, so nothing was changed, and it can be tried again (SF-61)
            _set(conn, cid, status='reported', applied_at=None, rollback_at=None, output=hide(str(exc))[:2000])
            return {'ok': False, 'id': cid, 'status': 'reported', 'error': hide(f'the rollback could not be planted, so nothing was changed: {exc}')[:500]}
        # the session may have died because the change cut it off, which is what the timer is for
        _set(conn, cid, status='unconfirmed', output=hide(str(exc))[:2000])
    else:
        _set(conn, cid, status='unconfirmed')
    _SOURCES.pop(cid, None)
    conn.execute('UPDATE network_changes SET source = NULL WHERE change_id = :i', {'i': cid})
    if hold:
        return {'ok': True, 'id': cid, 'status': 'unconfirmed', 'rollback_at': now + rollback, 'message': 'Confirm it before the timer runs out, or the device goes back.'}
    worker = threading.Thread(target=_settle, args=(db, cid, rollback), daemon=True)
    worker.start()
    if wait:
        worker.join(rollback + 400)
        return change(conn, cid)
    return {'ok': True, 'id': cid, 'status': 'unconfirmed', 'rollback_at': now + rollback}


def _settle(db, cid: int, rollback: int, refused: bool = False) -> None:
    """If it answers from a new connection, keep the change. If it doesn't, leave the timer to do its work, and wait to see it back."""
    from . import errlog
    conn = db.connect()
    try:
        c = change(conn, cid)
        d = get(conn, c['device'])
        applier = APPLIERS[d['platform']](cid)
        time.sleep(5)
        for _ in range(0 if refused else CONFIRM_TRIES):      # a refused change is not kept, whatever answers
            try:
                with session(db, conn, d, 'deploy', timeout=30) as run:
                    if applier.alive(run):
                        applier.confirm(run)
                        _set(conn, cid, status='confirmed', finished_at=int(time.time()))
                        read(db, conn, d['name'])
                        return
            except Exception:
                errlog.trace()
            time.sleep(10)
        if not refused:
            _set(conn, cid, status='rolling-back', output='the device stopped answering after the change: its timer will take it back')
        until = int(time.time()) + rollback + 300
        time.sleep(max(0, (c['rollback_at'] or 0) - time.time()))
        while time.time() < until:
            try:
                with session(db, conn, d, 'deploy', timeout=20) as run:
                    if applier.alive(run):
                        _set(conn, cid, status='rolled-back', finished_at=int(time.time()), output='the device went back to what it had, and answers again')
                        read(db, conn, d['name'])
                        return
            except Exception:
                pass
            time.sleep(10)
        _set(conn, cid, status='lost', finished_at=int(time.time()), output='the device has not answered since its timer ran out')
    except Exception:
        errlog.trace()
    finally:
        conn.close()


def confirm(db, conn: Conn, cid: int) -> dict:
    c = change(conn, cid)
    if c['status'] != 'unconfirmed':
        raise DeviceError(f'this change is {c["status"]}')
    if c.get('rollback_at') and time.time() >= c['rollback_at']:
        # the device's timer has run, or is running now: a confirm would keep a change the device has already taken back
        _set(conn, cid, status='rolling-back', output='the rollback timer ran out before it was confirmed: the device has gone back to what it had')
        raise DeviceError('the rollback timer has run out: the device has gone back to what it had. Read it again to see where it stands')
    d = get(conn, c['device'])
    with session(db, conn, d, 'deploy', timeout=30) as run:
        APPLIERS[d['platform']](cid).confirm(run)
    _set(conn, cid, status='confirmed', finished_at=int(time.time()))
    read(db, conn, d['name'])
    return change(conn, cid)


def as_dsl(conn: Conn, name: str) -> str:
    """Whatever this host or device runs, in the one syntax."""
    from . import inframeasure, netfacts
    return rostranspiler.from_model(netfacts.reading(conn, name), (inframeasure.reading(conn, name) or {}).get('firewall'))
