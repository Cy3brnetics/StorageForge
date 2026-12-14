"""Operator devices on the storage network: people's laptops and phones, for administration only (the ring, relay and lockdown design,
docs/superpowers/specs/2026-12-12-ring-relay-lockdown-design.md, section 2 "People: operator devices", Phase 5).

A device is not a member. It has two /32s from the operator slice (sfnet.operator_slice), one homed to access hub A and one to hub B,
and so two fixed profiles, path A and path B: if one hub is down the person switches to the other profile, by hand or with on-demand
rules. Each hub has the device as a peer for its own /32 only, and every other member trusts that hub's peer for the /32s homed to it as
well (sfnet.desired_peers). The hub forwards a device's traffic to the members' administration ports and to nothing else, with TCP's MSS
clamped, in the forward chain of the storage network table (accessrules._operator_forward); each member lets the devices' /32s in on
those ports only (accessrules.self_rules). Both are loaded by the sfnet-rules step, under the sf-fw-rollback timer like any rule change,
and on an access hub in a mesh that step turns forwarding on as well; its way back shuts the operator slice out on the hub, so a table
that goes back never leaves a device let through. Only this module's plan puts a device on its hubs: any other storage network plan
keeps what is placed (sfnetwork.placed). An access hub with no table loaded gets the operator device rules without the default deny.

The key pair is made on the device by default, and only its public half is typed here. "Make it for me" makes it here instead: an X25519
private key made off the device, kept sealed in the vault for the profile and recorded as a classical exception in the crypto
inventory. Each (device, hub) pair has its own preshared key, made in the vault by sfnetwork._ensure_psk with the next plan like every
pair's, and given out only in that path's profile, after a fresh second factor, over the web UI's hybrid TLS. Nothing here shows it again.

    enrol(conn, actor, ...)              a device, its two /32s and its hubs (hub A: the member the controller runs on, by default)
    revoke(conn, id, actor)              off its hubs and out of every table at the next plan; its addresses are never handed on
    listing(conn)                        each device, its paths, and the handshake each hub last read
    profile(conn, id, side, open_vault)  the wg-quick file of path a or b, with the pair's preshared key
    plan(conn, actor, rollback, ...)     the network's steps and the rules of the access hubs and of every member whose table is loaded
    inventory_rows(conn)                 the crypto inventory's rows: each device's two pairs, its key, and the access hubs' trust

Owner and admin roles enrol a device (permission sfnet.devices, which the operator role does not hold), for an account that holds it
too; a profile is given only to the person the device was enrolled for. A device whose account is turned off or no longer holds the
permission is suspended (sfnetwork.account_lapse) and comes off its hubs at the next plan; one whose account is removed is revoked.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import time

from . import accessrules, security, sfcontroller, sfnet, sfnetwork
from .db import Conn
from .when import now_text

NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}')
USER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@+-]{0,127}')
SIDES = ('a', 'b')
STEP = 'operator-profile'            # what the vault releases a device's keys for: its profile, and nothing else
KEEPALIVE = 25                       # the device calls its hub and keeps the path open
FRESH = 600                          # seconds: a hub's handshake with the device this recent counts as a person who can still get in


def key_secret(public_key: str) -> str:
    """The vault secret of a private key made here for a device ("make it for me"), named after its public half."""
    return f'sfnet-device-{hashlib.sha256(public_key.encode()).hexdigest()[:16]}-key'


def _hub(conn: Conn, network: dict, name, which: str) -> dict:
    """An access hub as a person named it: an active member that is a scanned host, with an address the device can call."""
    m = next((x for x in network['members'] if x['host'].lower() == str(name or '').strip().lower() and x['state'] == 'active'), None)
    if m is None:
        raise sfnet.NetworkError(f'hub {which.upper()}: {name or "(none)"} is not an active member of the storage network')
    if m['host'] == sfcontroller.NAME:
        raise sfnet.NetworkError(f'hub {which.upper()}: the controller\'s link does not forward, so it cannot be an access hub: pick a member that is a scanned host')
    if not conn.scalar('SELECT 1 FROM hosts WHERE hostname = :h', {'h': m['host']}):
        raise sfnet.NetworkError(f'hub {which.upper()}: {m["host"]} is not a scanned host')
    if not m.get('endpoint'):
        raise sfnet.NetworkError(f'hub {which.upper()}: {m["host"]} has no address a device can call: an access hub needs one (where the others call it)')
    if network.get('topology') == 'hub' and not m.get('hub'):
        raise sfnet.NetworkError(f'hub {which.upper()}: in the hub topology an access hub is one of the hubs, and {m["host"]} is a spoke')
    return m


def _default_hub(conn: Conn, network: dict) -> str:
    ctl = network.get('controller')
    if ctl and ctl != sfcontroller.NAME:
        return ctl
    raise sfnet.NetworkError('name hub A: the controller is on the network through its link, which does not forward, so it cannot be the default')


def _x25519() -> tuple[str, str]:
    """(private, public) in WireGuard's base64, made here: the classical exception "make it for me" records."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    key = X25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode(), base64.b64encode(pub).decode()


def enrol(conn: Conn, actor: str, name: str, username: str, public_key: str | None = None, hub_a: str | None = None, hub_b: str | None = None,
          make_key: bool = False, open_vault=None) -> dict:
    """A new device: its two /32s, its hubs and its public key (made on the device and typed here, or with make_key made here and
    sealed in the vault). Nothing reaches a host until the next plan."""
    from .vault import release_name
    name, username = str(name or '').strip(), str(username or '').strip()
    if not NAME.fullmatch(name):
        raise sfnet.NetworkError('a device name is letters, digits, space, dot, dash and underscore, up to 60')
    if not USER.fullmatch(username):
        raise sfnet.NetworkError('say whose device it is: an account name')
    lapse = sfnetwork.account_lapse(conn, username)
    if lapse:
        # only that person downloads its profiles, through a route that needs sfnet.devices: a device for anyone else is no use to anybody
        raise sfnet.NetworkError(f'a device is enrolled for an account that may have one: {lapse}')
    username = conn.scalar('SELECT username FROM users WHERE lower(username) = lower(:n)', {'n': username})
    network = sfnetwork.load(conn)
    if network is None:
        raise sfnet.NetworkError('there is no storage network yet')
    a = _hub(conn, network, hub_a or _default_hub(conn, network), 'a')
    b = _hub(conn, network, hub_b, 'b')
    if a['host'] == b['host']:
        raise sfnet.NetworkError('the two paths go through two different hubs: that is what lets one hub fail')
    private = None
    if make_key:
        private, public_key = _x25519()
    elif not sfnet.WGKEY.fullmatch(str(public_key or '').strip()):
        raise sfnet.NetworkError('give the device\'s WireGuard public key (wg pubkey prints it), or have the key made here')
    public_key = str(public_key).strip()
    if private is not None and open_vault is None:
        raise sfnet.NetworkError('a key made here is kept in the vault: unlock it')
    new_id = None
    for _ in range(5):
        try:
            with conn.tx():
                # read again inside the write: another enrolment may have taken the lowest two /32s since, and the unique indexes refuse
                # a second row with them on a database where two writers do not wait for each other
                rows = sfnetwork.device_rows(conn)
                if any(d['name'].lower() == name.lower() and not d['revoked'] for d in rows):
                    raise sfnet.NetworkError(f'there is already a device named {name}')
                if any(public_key in (m.get('public_key'), m.get('next_public_key')) for m in network['members']) or any(d['public_key'] == public_key for d in rows):
                    raise sfnet.NetworkError('that key is already on record: a key pair belongs to one device')
                addr_a, addr_b = sfnet.device_addresses(network, [x for d in rows for x in (d['address_a'], d['address_b'])])
                new_id = conn.scalar("""INSERT INTO sfnet_operators (username, name, public_key, key_made_here, address_a, address_b, hub_a, hub_b, created, created_by)
                                        VALUES (:u, :n, :k, :m, :aa, :ab, :ha, :hb, :t, :by) RETURNING id""",
                                     {'u': username, 'n': name, 'k': public_key, 'm': 1 if make_key else 0, 'aa': addr_a, 'ab': addr_b,
                                      'ha': a['host'], 'hb': b['host'], 't': int(time.time()), 'by': actor[:60]})
            break
        except sfnet.NetworkError:
            raise
        except Exception as exc:
            if not _unique(exc):
                raise
            time.sleep(0.05)
    if new_id is None:
        raise sfnet.NetworkError('other enrolments kept taking the same addresses: try again')
    if private is not None:
        # released for this device's profile only; a vault that cannot take it takes the device back with it
        try:
            with sfnetwork._opened(open_vault) as v:
                v.store_credential(key_secret(public_key), 'secret', private, policy={'hosts': [release_name(sfnet.device_name({'id': new_id}))], 'steps': [STEP]},
                                   made={'kind': 'wireguard', 'origin': 'generated'})
        except Exception:
            conn.execute('DELETE FROM sfnet_operators WHERE id = :i', {'i': new_id})
            raise
        finally:
            private = None
    return get(conn, new_id)


def _unique(exc: Exception) -> bool:
    """Whether a database error is a unique index refusing a second row (sqlite3 or psycopg)."""
    return 'unique' in f'{type(exc).__name__} {exc}'.lower()


def get(conn: Conn, device_id) -> dict:
    try:
        n = int(device_id)
    except (TypeError, ValueError):
        raise LookupError('no such device') from None
    row = next((d for d in sfnetwork.device_rows(conn) if d['id'] == n), None)
    if row is None:
        raise LookupError('no such device')
    return row


def revoke(conn: Conn, device_id, actor: str, guard: bool = True) -> dict:
    """The device is off: the next plan takes it off its hubs, and its /32s out of every member's table. A key made here goes from
    the vault now. Its addresses and key stay on record, so neither is handed to another device. guard: refused (the lockdown's
    dependency guard) when it is the last operator device in use while hosts are locked; an account that goes takes its devices
    with it regardless, and the lockdown alerts that no device is left."""
    d = get(conn, device_id)
    if d['revoked']:
        return d
    network = sfnetwork.load(conn) if guard else None
    if network is not None:
        from . import lockdown
        after = {**network, 'devices': [x for x in network.get('devices') or [] if x.get('id') != d['id']]}
        try:
            lockdown.guard(conn, network, after, f'revoking {d["name"]}')
        except lockdown.LockdownError as exc:
            raise sfnet.NetworkError(str(exc)) from None
    with conn.tx():
        conn.execute('UPDATE sfnet_operators SET revoked = :t WHERE id = :i', {'t': int(time.time()), 'i': d['id']})
        if d['key_made_here']:
            conn.execute("DELETE FROM device_credentials WHERE name = :n AND username = 'secret'", {'n': key_secret(d['public_key'])})
    return get(conn, d['id'])


def revoke_of(conn: Conn, username: str, actor: str) -> list[int]:
    """Every device of an account that goes (users.remove): a later account of the same name gets none of them. The ids revoked."""
    out = []
    for d in sfnetwork.device_rows(conn):
        if d['username'].lower() == str(username or '').lower() and not d['revoked']:
            revoke(conn, d['id'], actor, guard=False)      # a person who goes keeps no device, lockdown or not
            out.append(d['id'])
    return out


def _handshakes(conn: Conn, network: dict) -> dict:
    """{(hub, device public key): when that hub last had a handshake with it}, from the hubs' last readings."""
    out = {}
    for hub in sfnet.access_hubs(network):
        iface = sfnet._seen(sfnetwork.seen(conn, {**network, 'members': [m for m in network['members'] if m['host'] == hub]}).get(hub), sfnet.iface_of(network))
        for p in (iface or {}).get('peers') or []:
            if isinstance(p, dict) and p.get('public_key'):
                out[(hub, p['public_key'])] = p.get('handshake')
    return out


def listing(conn: Conn) -> dict:
    """{'slice', 'ports', 'devices': [... each with 'paths': {a|b: {'hub', 'address', 'handshake', 'profile_at', 'psk'}}]}."""
    network = sfnetwork.load(conn)
    if network is None:
        return {'slice': None, 'ports': [], 'devices': []}
    shakes = _handshakes(conn, network)
    pairs = {tuple(p['hosts']): p for p in sfnetwork.psk_pairs(conn, network)}
    out = []
    for d in network.get('devices') or []:
        row = {k: d[k] for k in sfnetwork.DEVICE_COLUMNS}
        row['suspended'] = d.get('suspended')
        row['paths'] = {}
        for side in SIDES:
            hub = d[f'hub_{side}']
            p = pairs.get(tuple(sorted((hub, sfnet.device_name(d)))))
            row['paths'][side] = {'hub': hub, 'address': d[f'address_{side}'], 'handshake': shakes.get((hub, d['public_key'])),
                                  'profile_at': d[f'profile_{side}_at'], 'psk': None if p is None else bool(p['secret']), 'pair_ok': bool(p and p['ok'])}
        out.append(row)
    return {'slice': sfnet.operator_slice(network), 'ports': accessrules.operator_ports(), 'devices': out}


def fresh_handshake(conn: Conn, now: float | None = None) -> bool:
    """Whether some device in use had a handshake with one of its hubs in the last FRESH seconds: a person can still get in."""
    now = time.time() if now is None else now
    return any(p['handshake'] and now - p['handshake'] <= FRESH for d in listing(conn)['devices'] if not d['revoked'] and not d['suspended'] for p in d['paths'].values())


def targets(network: dict) -> list[tuple[str, str]]:
    """(name, address) of each member a profile lists as an administration target: every active member, the controller's link as
    'controller'."""
    out = []
    for m in network['members']:
        if m['state'] != 'active' or '(revoked' in m['host']:
            continue
        out.append(('controller' if m['host'] == sfcontroller.NAME else m['host'], m['address']))
    return sorted(out, key=lambda x: ipaddress.ip_address(x[1]))


def profile_text(network: dict, device: dict, side: str, psk: str, private_key: str | None = None, when: str | None = None) -> str:
    """The wg-quick file of one path. It routes the network's range through that path's hub and nothing else, so the device's own
    traffic is untouched. With a key made on the device the PrivateKey line is left for the person to fill in."""
    if side not in SIDES:
        raise sfnet.NetworkError('a path is a or b')
    hub = sfnet.member(network, device[f'hub_{side}'])
    if hub is None or hub['state'] != 'active' or not hub.get('endpoint'):
        raise sfnet.NetworkError(f'the hub of path {side.upper()}, {device[f"hub_{side}"]}, is not an active member with an address to call')
    if not re.fullmatch(r'[A-Za-z0-9+/]{43}=', psk or ''):
        raise sfnet.NetworkError('the pair\'s preshared key is not one WireGuard takes')
    endpoint = sfnet.format_endpoint(hub['endpoint'], hub.get('endpoint_port') or network['port'])
    lines = [f'# {device["name"]}: path {side.upper()}, through {hub["host"]}. Written by the controller{f" on {when}" if when else ""}.',
             '# For administration only: SSH and the administration panels of the members below, and nothing else.',
             f'# If {hub["host"]} is down, switch to the profile of path {"B" if side == "a" else "A"}.',
             '# Members on the private network:']
    lines += [f'#   {addr:<15}  {name}' for name, addr in targets(network)]
    if private_key is None:
        lines.append('# This device made its own key: put its private key in the PrivateKey line, or import this file into the app that made it.')
    lines += ['', '[Interface]', f'PrivateKey = {private_key or "THIS-DEVICE-PRIVATE-KEY"}', f'Address = {device[f"address_{side}"]}/32', '',
              '[Peer]', f'PublicKey = {hub["public_key"]}', f'PresharedKey = {psk}', f'Endpoint = {endpoint}',
              f'AllowedIPs = {network["range"]}', f'PersistentKeepalive = {KEEPALIVE}', '']
    return '\n'.join(lines)


def profile(conn: Conn, device_id, side: str, username: str, open_vault=None) -> dict:
    """{'config', 'qr_svg', 'filename', 'hub'}: the profile of one path, with the pair's preshared key and, for a key made here, the
    private key. Given only to the person the device was enrolled for; the route asks for a fresh second factor first."""
    from . import qrsvg
    from .vault import release_name
    d = get(conn, device_id)
    if d['revoked']:
        raise sfnet.NetworkError('this device was revoked')
    if d['username'].lower() != str(username or '').lower():
        raise PermissionError(f'this device was enrolled for {d["username"]}: only they download its profiles')
    if d['suspended']:
        raise sfnet.NetworkError(f'this device is not in use: {d["suspended"]}')
    side = str(side or '').lower()
    if side not in SIDES:
        raise sfnet.NetworkError('a path is a or b')
    network = sfnetwork.load(conn)
    me = sfnet.device_name(d)
    rec = sfnetwork._psk_state(conn)['pairs'].get(sfnet.pair_key(d[f'hub_{side}'], me))
    if rec is None:
        raise sfnet.NetworkError(f'path {side.upper()} has no preshared key yet: the next plan makes it. Save the operator device plan first')
    with sfnetwork._opened(open_vault) as v:
        psk = v.credential(rec['secret'], host=release_name(me), step=STEP)['password']
        private = v.credential(key_secret(d['public_key']), host=release_name(me), step=STEP)['password'] if d['key_made_here'] else None
    try:
        text = profile_text(network, d, side, psk, private, now_text())
    finally:
        psk = private = None
    with conn.tx():
        conn.execute(f'UPDATE sfnet_operators SET profile_{side}_at = :t, profile_{side}_key = :k WHERE id = :i',
                     {'t': int(time.time()), 'k': sfnet.member(network, d[f'hub_{side}'])['public_key'], 'i': d['id']})
    plain = '\n'.join(line for line in text.splitlines() if line and not line.startswith('#'))     # the QR code carries the lines a device reads
    slug = re.sub(r'[^a-z0-9]+', '-', d['name'].lower()).strip('-')[:40] or f'device-{d["id"]}'
    return {'config': text, 'qr_svg': qrsvg.svg(plain) or None, 'filename': f'{slug}-path-{side}.conf', 'hub': d[f'hub_{side}']}


def rule_hosts(conn: Conn, network: dict) -> list[tuple[str, str]]:
    """(member, scope) for each member an operator device plan loads the rules on: every access hub, and every hub a revoked device
    had (its forward rules go), and every other member whose table is loaded already, for its operator rule. A member whose table is
    loaded gets it whole (scope ''). An access hub that has none gets the operator device rules alone (scope 'operators': no default
    deny, accessrules.operators_ruleset); any other member that has none gets nothing here. The default deny is the storage network
    rules plan's to turn on."""
    hubs = {d[f'hub_{s}'] for d in network.get('devices') or [] for s in SIDES}
    out = []
    for h in accessrules.plan_hosts(conn):
        on = accessrules.loaded(security.measurement(conn, h, 'infra'))
        if on:
            out.append((h, ''))
        elif h in hubs:
            out.append((h, 'operators'))
    return out


def plan(conn: Conn, actor: str, rollback, open_vault=None) -> dict:
    """Save a change plan with the network's steps (the hubs' device peers and the other members' extra /32s) and, first, an
    sfnet-rules step with this rollback timer on each member rule_hosts names: on an access hub it also turns forwarding on, and its
    way back shuts the operator slice out (steps_sfnetrules.py). {'plan_id', 'tasks', 'name'}."""
    from . import changes
    try:
        minutes = int(str(rollback or '').strip())
    except ValueError:
        minutes = 0
    if not 0 < minutes <= accessrules.ROLLBACK_MAX:
        raise sfnet.NetworkError(f'a change to an access hub\'s forward rules needs a rollback timer: 1 to {accessrules.ROLLBACK_MAX} minutes')
    sfnetwork.observe(conn)
    sfnetwork._ensure_psk(conn, sfnetwork._network(conn), actor, open_vault)
    network = sfnetwork.load(conn)
    hosts = rule_hosts(conn, network)
    for h, scope in hosts:
        accessrules.member_ruleset(conn, h, scope)          # every table builds before the plan names one
    todo = [{'type': 'sfnet-rules', 'host': h, 'params': {'state': 'present', 'rollback': str(minutes), **({'scope': scope} if scope else {})}}
            for h, scope in hosts] + sfnetwork.tasks(conn, devices=True)
    if not todo:
        return {'plan_id': None, 'tasks': 0}
    name = f'Operator devices {now_text(seconds=True)}'
    return {'plan_id': changes.save_plan(conn, {'name': name, 'tasks': todo}, actor), 'tasks': len(todo), 'name': name}


# ── the crypto inventory's rows ──────────────────────────────────────
MADE_HERE_EXCEPTION = ('Exception recorded on 2026-12-13 with operator devices (the owner\'s decision 9: two access hubs, two profiles). The '
                       'device\'s X25519 private key was made by the controller, not on the device, and is kept sealed in the vault for its '
                       'profiles. WireGuard has no post-quantum key exchange; each of its two pairs still has its own preshared key, so '
                       'recorded traffic stays sealed. Until the device is enrolled again with a key it made itself.')
HUB_TRUST_EXCEPTION = ('Exception recorded on 2026-12-13 with operator devices: every member trusts this access hub\'s peer for the operator '
                       '/32s homed to it as well as its own address, so a hub that is taken over can send as those devices, to the '
                       'administration ports only. What it carries stays end to end (SSH with pinned host keys and hybrid key exchange, TLS), '
                       'and SSH keys and the sign-in service still stand in the way. It never carries the other path\'s /32s.')


def inventory_rows(conn: Conn, pairs: list[dict] | None = None) -> list[dict]:
    """Rows for cryptoinventory._wireguard: per device, its two pairs and its key, and per access hub its trust. pairs: psk_pairs,
    when the caller has them."""
    from .cryptoinventory import row
    network = sfnetwork.load(conn)
    mech = 'X25519 + a preshared key (WireGuard PSK, 256 bits)'
    used = sfnet.devices(network) if network else []
    made = sum(1 for d in used if d['key_made_here'])
    # always there, so the inventory's guard can point at it: the devices, and how many have a key made here (each an exception below)
    out = [row('sfnet-operator-devices', 'WireGuard', 'Operator devices on the storage network', mech, 'classical-exception' if made else 'hybrid',
               (f'{len(used)} device(s), two pairs each, each pair with its own preshared key; {made} with a key made by the controller.' if used
                else 'No operator device.') + ' A device\'s key is made on the device unless someone has it made here, which is recorded per device.')]
    for d in (network or {}).get('devices') or []:
        if d.get('suspended'):
            out.append(row(f'sfnet-device-off:{d["id"]}', 'WireGuard', f'Operator device {d["name"]}: not in use', mech, 'needs-action',
                           f'{d["suspended"][0].upper()}{d["suspended"][1:]}, so this device is off its hubs from the next operator device plan.',
                           'Save and deploy the operator device plan, and revoke the device if its person is gone for good.', peer=sfnet.device_name(d)))
    if not used:
        return out
    pairs = {tuple(p['hosts']): p for p in (pairs if pairs is not None else sfnetwork.psk_pairs(conn, network))}
    for d in sfnet.devices(network):
        me = sfnet.device_name(d)
        for side in SIDES:
            hub = d[f'hub_{side}']
            p = pairs.get(tuple(sorted((hub, me))))
            item, rid = f'Operator device {d["name"]}: path {side.upper()} through {hub}', f'sfnet-device:{d["id"]}:{side}'
            if p and p['ok']:
                out.append(row(rid, 'WireGuard', item, mech, 'hybrid', f'The hub and the device\'s profile hold the pair\'s key ({p["secret"]}).', peer=me, hosts=[hub]))
            elif p and p['secret'] and p['ends'].get(hub) is True:
                h = sfnet.member(network, hub) or {}
                why = ('The hub\'s key changed since the profile of this path was given out: the device calls a key the hub no longer answers to.'
                       if d.get(f'profile_{side}_at') and d.get(f'profile_{side}_key') != h.get('public_key')
                       else 'The hub holds the pair\'s key, and no profile with it was given out since it was made.')
                out.append(row(rid, 'WireGuard', item, mech, 'needs-action', why,
                               f'Download the profile of path {side.upper()} again and install it on the device.', peer=me, hosts=[hub]))
            else:
                out.append(row(rid, 'WireGuard', item, 'X25519 alone', 'needs-action', 'The pair\'s preshared key is not on the hub yet: its handshake is X25519 alone.',
                               'Save the operator device plan with the vault unlocked and deploy it, then download the profile.', peer=me, hosts=[hub]))
        if d['key_made_here']:
            out.append(row(f'sfnet-device-key:{d["id"]}', 'WireGuard', f'Operator device {d["name"]}: its key, made by the controller', 'X25519', 'classical-exception',
                           MADE_HERE_EXCEPTION, peer=me))
    for hub in sfnet.access_hubs(network):
        out.append(row(f'sfnet-access-hub:{hub}', 'WireGuard', f'Access hub {hub}: trusted for the operator devices homed to it', 'WireGuard AllowedIPs (a trust, not a cipher)',
                       'classical-exception', HUB_TRUST_EXCEPTION + f' Homed here: {", ".join(sfnet.homed(network, hub))}.', host=hub))
    return out
