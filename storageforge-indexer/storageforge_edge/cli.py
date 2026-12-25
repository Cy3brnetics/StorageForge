"""storageforge-edge: the edge controller's command.

    storageforge-edge init [--domain D] [--port P] [--admin NAME] [--display-name N] [--logo F] [--favicon F] [--role-groups G=R,...]
                           [--tls-name N]...    the data folder, its keys, certificates and database (a key or certificate that is
                                                there is kept); with a domain, the sign-in service's configuration; with --admin,
                                                its first user, in the admin group
    storageforge-edge authelia user add NAME (--role R | --group G...) | passwd NAME | remove NAME | list
                                                the sign-in service's users file (argon2id): break-glass, no sign-in needed
    storageforge-edge authelia codes            the one-time codes it wrote (registering a second factor needs one)
    storageforge-edge authelia config           its configuration, made again from the settings
    storageforge-edge authelia idle [--minutes N]   the minutes without input after which the open page signs out (5 to 30, 15)
    storageforge-edge brand set [--display-name N] [--logo F | --no-logo] [--favicon F | --no-favicon]
    storageforge-edge token new --kind exit|site --name N [--endpoint A[:P]] [--controller-endpoint A[:P]] [--via EXIT]
                                                              a one-time enrolment token, shown once, good for 24 hours. Once the
                                                              controller is on the edge network it enrols over it (bootstrap.py):
                                                              an exit's endpoint is where the controller calls it, a site's via is
                                                              the enrolled exit it joins through
    storageforge-edge link token --file F | wait [--seconds S] the controller's own link to the edge network (link.py): its token,
                                                              written while it has not joined, and a wait until it has
    storageforge-edge nodes list                              the enrolled nodes and how their last bundle went
    storageforge-edge bundle new --node N --file DEST=SRC[:MODE] [--check CMD] [--reload CMD]   the next signed bundle for a node
    storageforge-edge audit verify                            checks the audit log's hash chain
    storageforge-edge net create [--range R] [--port P] [--avoid RANGE_OR_PORT]...   the edge network (else made at the first enrolment)
    storageforge-edge net show [--json] | publish | endpoint EXIT ADDRESS[:PORT] [--controller A[:P]|-] | renew-psk [--node N]
                                                              the edge network: its members and pairs, a bundle for every node whose
                                                              part changed, where sites (and the controller) call an exit, new
                                                              preshared keys
    storageforge-edge site add NAME [--host H] [--allow ADDRESS:PORT[/udp]]... | list [--json] | allow NAME TARGET... | retire NAME
    storageforge-edge site target add|remove RESOURCE SITE ADDRESS PORT   | exit RESOURCE [EXIT...] [--standby EXIT]... [--drain EXIT]...
                                                              sites, their allow lists and the targets each resource has on them,
                                                              and the exits a resource is served from, whole, in order: the ones
                                                              named first active, then the standbys, then the drained (each a
                                                              plan, applied as cli); no exit at all: it is served from none
    storageforge-edge exits [--json] | drain EXIT | undrain EXIT | check
                                                              every exit's health and role per resource (exithealth.py); an exit
                                                              taken out of DNS for everything it serves, or given it back (a plan);
                                                              health observed and the records followed now (serve does it every
                                                              15 seconds)
    storageforge-edge worker add NAME --main FILE [--module FILE[:TYPE]]... [--outbound HOST]... [--var K=V]... [--durable-object B=Class]...
                             | list | show NAME [--version V] | attach RESOURCE WORKER [--fail closed|open] [--timeout-ms N]
                               [--memory-mb N] | detach RESOURCE | remove NAME | logs [--resource R] [--exit E]
                                                              edge functions (edgeworkers.py, docs/edge-workers.md): each change a
                                                              plan, shown with its code diff, applied with --apply or plan apply
    storageforge-edge dns-client show [--json] | set EXIT [--on|--off] [--publish|--no-publish] [--zone Z] [--auth token|tunnel] [--reset-ca]
                     [--log-names|--no-log-names] [--keep-days N] [--upstream ADDR#NAME]... [--apply] | token DEVICE [--mobileconfig FILE]
                     [--apply] | names [--device D] [--json]
                                                              the remote devices' encrypted DNS (devicedns.py, docs/edge-devices.md):
                                                              set and token are plans; token's answer is shown once
    storageforge-edge site-dns show [--json] | setup SITE         a site's encrypted DNS for its LAN (sitedns.py): its settings, and what
                                                              LAN devices and DHCP are set to; dns-site-set and dns-site-client are
                                                              plans (plan new)
    storageforge-edge plan new KIND [--set KEY=VALUE]... [--apply] | list [--json] | apply ID | discard ID
                                                              the page's plans, from the host (break-glass: applied as cli)
    storageforge-edge tls show | use --cert F --key F | renew [--tls-name N]... | check [--address HOST:PORT]
    storageforge-edge crypto [--json]                         the crypto inventory
    storageforge-edge admin token NAME | trust NAME --key-file F|- | list [--json] | remove NAME
                                                              main controllers that manage this one by signed requests (admin.py):
                                                              a one-time token to adopt it, shown once, or a public key a deploy pins
    storageforge-edge node-token NAME --kind exit|site [--allow ADDRESS:PORT[/udp]]... [--endpoint ...] [--controller-endpoint ...]
                                                              for a deploy on this controller's own host: the one-time token of a
                                                              node that runs here too, on stdout only (nothing when it is enrolled);
                                                              a site is added first, with its allow list
    storageforge-edge ident                                  for a deploy: fingerprint, certificate SHA-256 and the edge network's port
    storageforge-edge kit --answers FILE [--apply]            the wizard without a main controller (standalone.py): a plan that,
                                                              applied, gives each host its compose file with its token, and the
                                                              nftables lines for a Proxmox VE host's forwards
    storageforge-edge backup --out FILE [--passphrase-file F | --recipient age1pq1...]
    storageforge-edge restore FILE [--passphrase-file F | --identity F] [--force]
    storageforge-edge serve [--listen 127.0.0.1:8470] [--internal] [--nodes-listen 0.0.0.0:8471]
                                                              the page and the API, over TLS (--internal: with the certificate
                                                              only the reverse proxy trusts, as in the compose file); the nodes'
                                                              own listener, which the link forwards to from the edge network
    storageforge-edge healthcheck [--listen ...] [--internal]  whether serve answers, its certificate pinned (Docker's HEALTHCHECK)

The data folder is --data, else $STORAGEFORGE_EDGE_DATA, else /var/lib/storageforge-edge. What the command line changes is
audited as cli:<the shell user>; it is for the controller's own host, where whoever runs it owns the data folder anyway, and it
works with the sign-in service down (break-glass). The web page's changes go through plans (plans.py).

A password is read from the terminal, twice, or with --password-stdin from one line of standard input: never from an argument, which
the process list shows.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import http.client
import json
import os
import shlex
import socket
import sqlite3
import ssl
import sys
import threading
import time
import traceback
from pathlib import Path

from . import access, admin, authelia, backup, bootstrap, brand, bundles, controller, edgedevices, edgelogin, edgenet, edgesites, edgevisitors, inventory, keys, monitor, plans, seal, store, tls, tokens
from .controller import Controller

DEFAULT_LISTEN = '127.0.0.1:8470'


def _login(args, ctl: Controller) -> int:
    """The people who sign in to published resources (edgelogin.py): not the controller's own users. A change is published at
    once: each exit with a sign-in portal gets the file again, sealed to it."""
    where = edgelogin.ensure(ctl)
    if args.usub == 'list':
        rows = authelia.list_users(where)
        if args.json:
            print(json.dumps(rows, indent=1))
        for u in [] if args.json else rows:
            print(f'{u["username"]:<24} {",".join(u["groups"]):<32} {"disabled" if u["disabled"] else ""}')
        if not rows and not args.json:
            print('no one yet: storageforge-edge login user add NAME --group GROUP')
        return 0
    detail: dict = {}
    if args.usub == 'add':
        authelia.add_user(where, args.name, _read_password(args, f'Password for {args.name}'), args.group, args.email or '', args.display or '')
        detail = {'groups': args.group}
    elif args.usub == 'passwd':
        authelia.set_password(where, args.name, _read_password(args, f'New password for {args.name}'))
    elif args.usub == 'remove':
        authelia.remove_user(where, args.name)
    with ctl.connect() as conn:
        with store.tx(conn):
            ctl.audit(conn, _actor(), f'login-user-{args.usub}', 'ok', args.name, detail)
        done = ctl.publish(conn, _actor(), quiet=True)
    if done.get('made'):
        print(f'sent to {", ".join(sorted(done["made"]))}')
    return 0


def _actor() -> str:
    try:
        return 'cli:' + getpass.getuser()
    except (KeyError, OSError):
        return 'cli'


def _read_password(args, prompt: str = 'Password') -> str:
    if getattr(args, 'password_stdin', False):
        return sys.stdin.readline().rstrip('\n')
    first = getpass.getpass(f'{prompt} ({authelia.MIN_PASSWORD} characters or more): ')
    if getpass.getpass('The same again: ') != first:
        raise authelia.AutheliaError('the two passwords are not the same')
    return first


def _split(listen: str) -> tuple[str, int]:
    host, _, port = listen.rpartition(':')
    return host.strip('[]') or '0.0.0.0', int(port)


def _url(listen: str) -> str:
    host, port = _split(listen)
    host = '127.0.0.1' if host in ('0.0.0.0', '::', '') else host
    return f'https://{"[" + host + "]" if ":" in host else host}:{port}/'


# ── init, the sign-in service's users, the brand ────────────────────
def _image(path, what: str, ico: bool = False) -> bytes | None:
    if path is None:
        return None
    with open(path, 'rb') as f:
        return brand.check_image(f.read(brand.MAX_IMAGE + 1), what, ico)


def _init(args) -> int:
    groups = access.parse_mapping(args.role_groups) if args.role_groups else None
    ctl, made = Controller.init(args.data, _actor(), args.tls_name, domain=args.domain, port=args.port, role_groups=groups,
                                display_name=args.display_name, logo=_image(args.logo, 'logo'),
                                favicon=_image(args.favicon, 'favicon', ico=True))
    cert = tls.info(ctl.tls_dir)
    print(f'{"made" if made else "kept"} {ctl.path}')
    print(f'  signing key   {ctl.fingerprint} (Ed25519 + ML-DSA-87)')
    print(f'  certificate   SHA-256 {cert["sha256_colons"]}')
    print(f'                {cert["algorithm"]}, {"self-signed" if cert["self_signed"] else "yours"}, for {", ".join(cert["names"])}')
    with ctl.connect() as conn:
        url = ctl.public_url(conn)
        mapping = access.mapping(conn)
    if url:
        print(f'  sign-in       {url}/authelia (configuration in {ctl.authelia_dir})')
    else:
        print('  sign-in       none: give --domain to configure the sign-in service', file=sys.stderr)
    if args.admin:
        if not url:
            raise authelia.AutheliaError('--admin needs --domain: the first admin is a user of the sign-in service')
        if any(u['username'] == args.admin for u in authelia.list_users(ctl.authelia_dir)):
            print(f'there is a user {args.admin} already: --admin changed nothing', file=sys.stderr)
        else:
            group = next(g for g, r in sorted(mapping.items()) if r == 'admin')
            authelia.add_user(ctl.authelia_dir, args.admin, _read_password(args, f'Password for {args.admin}'), [group], args.admin_email or '')
            with ctl.connect() as conn, store.tx(conn):
                ctl.audit(conn, _actor(), 'authelia-user-add', 'ok', args.admin, {'groups': [group], 'first': True})
            print(f'  first admin   {args.admin}, in {group}: sign in at {url}/ and register a second factor (the one-time code it')
            print('                asks for is in: storageforge-edge authelia codes)')
    return 0


def _authelia(args, ctl: Controller) -> int:
    where = ctl.authelia_dir
    if args.sub == 'codes':
        print(authelia.codes(where) or 'no one-time code has been written yet')
        return 0
    if args.sub == 'idle':
        with ctl.connect() as conn:
            if args.minutes is not None:
                with store.tx(conn):
                    before = authelia.idle_minutes(conn)
                    authelia.set_idle_minutes(conn, args.minutes)
                    ctl.audit(conn, _actor(), 'idle-signout-change', 'ok', 'settings:idle_signout', {'from': before, 'to': args.minutes})
            print(f'the open page signs out after {authelia.idle_minutes(conn)} minutes without input'
                  + ('' if args.minutes is None else ' (pages already open take it when they are reloaded)'))
        return 0
    if args.sub == 'config':
        with ctl.connect() as conn:
            done = ctl.write_authelia(conn)
        if done is None:
            raise authelia.AutheliaError('no domain is set: storageforge-edge init --domain NAME')
        print(f'{where / "configuration.yml"} made again; restart the sign-in service to take it (docker compose restart authelia)')
        return 0
    if args.usub == 'list':
        rows = authelia.list_users(where)
        if args.json:
            print(json.dumps(rows, indent=1))
        for u in [] if args.json else rows:
            print(f'{u["username"]:<24} {",".join(u["groups"]):<32} {"disabled" if u["disabled"] else ""}')
        if not rows and not args.json:
            print('no user yet: storageforge-edge authelia user add NAME --role admin')
        return 0
    detail: dict = {}
    if args.usub == 'add':
        with ctl.connect() as conn:
            mapping = access.mapping(conn)
        groups = list(args.group or [])
        if args.role:
            groups.append(next((g for g, r in sorted(mapping.items()) if r == args.role), None) or '')
        if not groups or not all(groups):
            raise authelia.AutheliaError('give --role (a group mapped to it is used) or --group')
        unmapped = [g for g in groups if g not in mapping]
        if unmapped and not any(g in mapping for g in groups):
            print(f'note: {", ".join(unmapped)} is given no role here, so this user is refused until a group of theirs is', file=sys.stderr)
        authelia.add_user(where, args.name, _read_password(args, f'Password for {args.name}'), groups, args.email or '')
        detail = {'groups': groups}
    elif args.usub == 'passwd':
        authelia.set_password(where, args.name, _read_password(args, f'New password for {args.name}'))
    elif args.usub == 'remove':
        authelia.remove_user(where, args.name)
    with ctl.connect() as conn:
        with store.tx(conn):
            ctl.audit(conn, _actor(), f'authelia-user-{args.usub}', 'ok', args.name, detail)
        if args.usub in ('add', 'remove'):
            ctl.publish(conn, _actor(), quiet=True)       # whose devices reach the page as a private resource
    print({'add': f'added {args.name}', 'passwd': f'new password for {args.name}',
           'remove': f'removed {args.name}'}[args.usub] + ' (the sign-in service reads the file again by itself)')
    return 0


def _brand(args, ctl: Controller) -> int:
    logo = b'' if args.no_logo else _image(args.logo, 'logo')
    fav = b'' if args.no_favicon else _image(args.favicon, 'favicon', ico=True)
    with ctl.connect() as conn:
        with store.tx(conn):
            brand.set_(conn, args.display_name, logo, fav)
            ctl.audit(conn, _actor(), 'brand-change', 'ok', 'settings:brand',
                      {'changed': sorted(k for k, v in (('display_name', args.display_name), ('logo', logo), ('favicon', fav)) if v is not None)})
        ctl.after_brand(conn)
        print(json.dumps(brand.public(conn)))
    return 0


# ── tokens, nodes, bundles, audit ───────────────────────────────────
def _token(args, ctl: Controller) -> int:
    with ctl.connect() as conn:
        text = ctl.new_token(conn, args.name, args.kind, _actor(), replace=args.replace, endpoint=args.endpoint,
                             ctl_endpoint=args.controller_endpoint, via=args.via)
    how = ('It enrols over the edge network: the node needs no address of this controller.' if text.startswith(tokens.PREFIX2) else
           'It enrols at this controller\'s URL (STORAGEFORGE_EDGE_URL on the node): this controller is not on the edge network yet.')
    print(f'One-time token for {args.kind} {args.name}, good for {tokens.HOURS} hours. {how} It is shown only now:', file=sys.stderr)
    print(text)
    return 0


def _link(args, ctl: Controller) -> int:
    """The controller's own link to the edge network (link.py, the compose file's link service)."""
    if args.sub == 'token':
        print(bootstrap.link_token(ctl, args.file, int(time.time())))
        return 0
    end = time.time() + args.seconds
    while True:
        with ctl.connect() as conn:
            c = edgenet.controller_of(edgenet.load(conn))
        if c:
            print(f'the controller is on the edge network at {c["address"]}')
            return 0
        if time.time() >= end:
            print('the controller\'s link has not joined the edge network: docker compose logs link says why', file=sys.stderr)
            return 1
        time.sleep(2)


def _admin(args, ctl: Controller) -> int:
    """Main controllers that manage this one (admin.py)."""
    with ctl.connect() as conn:
        if args.sub == 'token':
            text = admin.new_token(ctl, conn, args.name, _actor())
            print(f'One-time admin token for {args.name}, good for {admin.TOKEN_HOURS} hours. Give it to the main controller '
                  '(Edge, Adopt an existing install) with this controller\'s address. It is shown only now:', file=sys.stderr)
            print(text)
            return 0
        if args.sub == 'trust':
            raw = sys.stdin.read() if args.key_file == '-' else open(args.key_file, encoding='ascii').read()
            try:
                public = json.loads(raw)
            except ValueError:
                try:
                    public = json.loads(base64.b64decode(raw.strip(), validate=True))
                except (ValueError, binascii.Error):
                    raise ValueError('the key file holds a public key as JSON (or that JSON in base64)') from None
            got = admin.trust(ctl, conn, args.name, public, _actor())
            print(f'{args.name} {"is trusted" if got["changed"] else "was trusted already"}, key {got["fingerprint"]}')
            return 0
        if args.sub == 'remove':
            gone = admin.remove(ctl, conn, args.name, _actor())
            with store.tx(conn):
                dev = edgedevices.remove_admin_client(conn, args.name, int(time.time()))
                if dev:
                    ctl.audit(conn, _actor(), 'device-revoke', 'ok', edgedevices.admin_device_name(args.name), {'admin_client': args.name})
            if dev:
                ctl.publish(conn, _actor(), quiet=True)
            print(f'{args.name} ' + ('is no longer trusted' if gone else 'was not trusted') + ('; its device is revoked' if dev else ''))
            return 0
        if args.sub == 'client-device':
            return _admin_device(args, ctl, conn)
        rows = admin.listing(conn)
    if args.json:
        print(json.dumps(rows, indent=1))
        return 0
    if not rows:
        print('no main controller manages this one: admin token NAME makes a one-time token to adopt it')
    for r in rows:
        seen = time.strftime('%Y-%m-%d %H:%M', time.gmtime(r['last_seen'])) if r['last_seen'] else 'never'
        print(f'{r["name"]:<20} {r["how"]:<9} key {r["fingerprint"][:16]}…  last request {seen}')
    return 0


def _admin_device(args, ctl: Controller, conn) -> int:
    """A main controller's own way in (edgedevices.add_admin_client): its host's WireGuard device on an exit's client network, which
    reaches this controller's page there over the edge network. Run by its deploy on this host; the preshared key comes on standard
    input (or a file only root reads), never on a command line. Waits for the exit to have joined. Prints one line the deploy reads
    back, with nothing secret in it."""
    psk = (sys.stdin.readline() if args.psk_file == '-' else Path(args.psk_file).read_text()).strip()
    if not conn.execute('SELECT 1 FROM edge_admins WHERE name = ?', (args.name,)).fetchone():
        raise ValueError(f'{args.name} is not a trusted admin client here: admin trust {args.name} first')
    end = time.time() + args.wait
    while True:
        try:
            network = edgenet.load(conn)
            with store.tx(conn):
                got = edgedevices.add_admin_client(conn, args.name, args.exit, args.public_key, psk, _actor(), int(time.time()),
                                                   avoid=[network['range']] if network else ())
                ctl.audit(conn, _actor(), 'device-add', 'ok', got['device'], {'admin_client': args.name, 'exit': args.exit, 'address': got['address'],
                                                                             'public_key': args.public_key, 'preshared_key': 'sealed to the exit'})
            break
        except edgedevices.DeviceError as exc:
            if time.time() >= end or not any(w in str(exc) for w in ('not an enrolled exit', 'no place on the edge network', 'no public address')):
                raise
            time.sleep(3)
    psk = None
    ctl.publish(conn, _actor(), quiet=True)
    print(f'EDGE-ADMIN-DEVICE client={got["client"]} exit={got["exit"]} address={got["address"]} exit_address={got["exit_address"]} '
          f'port={got["port"]} endpoint={got["endpoint"]} exit_public={got["exit_public"]}')
    return 0


def _node_token(args, ctl: Controller) -> int:
    """A node that runs on this controller's own host, as a deploy puts it there: its token goes to stdout and nowhere else, which
    the deploy writes into a file only root reads. Nothing is printed for a node that is enrolled already, so a rerun changes
    nothing."""
    with ctl.connect() as conn:
        if conn.execute('SELECT 1 FROM edge_nodes WHERE name = ?', (args.name,)).fetchone():
            return 0
        site = conn.execute('SELECT state FROM edge_sites WHERE name = ?', (args.name,)).fetchone()
        if args.kind == 'site' and not site:
            params = {'name': args.name, 'allowed': args.allow or [], **({'via': args.via} if args.via else {})}
            done = plans.apply(ctl, conn, plans.make(ctl, conn, 'site-add', params, _actor(), ALL)['id'], _actor(), ALL, reconfirm='cli')
            text = done['shown_once'].get('token')
        else:
            text = ctl.new_token(conn, args.name, args.kind, _actor(), endpoint=args.endpoint, ctl_endpoint=args.controller_endpoint,
                                 via=args.via)
    if text:
        sys.stdout.write(text + '\n')
    return 0


def _ident(args, ctl: Controller) -> int:
    """One line a deploy reads back: this controller's key fingerprint, its certificate's SHA-256 and the edge network's port (none
    before the network is made). Nothing secret."""
    with ctl.connect() as conn:
        network = edgenet.load(conn)
    try:
        sha = ctl.tls_fingerprint
    except (OSError, tls.TlsError):
        sha = ''
    print(f'EDGE-IDENT fingerprint={ctl.fingerprint} tls={sha} port={network["port"] if network else ""}')
    return 0


def _kit(args, ctl: Controller) -> int:
    from . import standalone
    answers = json.loads(open(args.answers, encoding='utf-8').read())
    with ctl.connect() as conn:
        made = plans.make(ctl, conn, 'deploy-kit', answers, _actor(), ALL)
        _show_plan(made)
        if not args.apply:
            print(f'plan {made["id"]} made: storageforge-edge plan apply {made["id"]} gives each host its files', file=sys.stderr)
            return 0
        done = plans.apply(ctl, conn, made['id'], _actor(), ALL, reconfirm='cli')
    for host, files in (done['shown_once'].get('kit') or {}).items():
        print(f'# ── {host} ' + '─' * max(4, 60 - len(host)))
        for name, text in files.items():
            print(f'# {name}')
            print(text)
    print(standalone.SHOWN_ONCE, file=sys.stderr)
    return 0


def _nodes(args, ctl: Controller) -> int:
    with ctl.connect() as conn:
        rows = ctl.nodes(conn)
    if args.json:
        print(json.dumps(rows, indent=1))
        return 0
    if not rows:
        print('no node is enrolled yet: storageforge-edge token new --kind exit|site --name NAME')
    for r in rows:
        pulled = time.strftime('%Y-%m-%d %H:%M', time.localtime(r['last_pull'])) if r['last_pull'] else 'never'
        print(f'{r["name"]:<24} {r["kind"]:<5} {r["state"]:<9} bundle {r["applied_serial"]}/{r["bundle_serial"]}  last pull {pulled}')
    return 0


def _updates(args, ctl: Controller) -> int:
    """The exits' update turns (updatelease.py): show them, resume a halted rollout, set how many turns at once and how long."""
    from . import updatelease
    with ctl.connect() as conn:
        if args.sub == 'resume':
            if not updatelease.resume(ctl, conn, args.release, 'cli'):
                print(f'the rollout of {args.release} is not halted')
                return 1
            print(f'the rollout of {args.release} is resumed: the exits take turns for it again')
            return 0
        if args.sub == 'set':
            with store.tx(conn):
                now = updatelease.set_settings(conn, args.turns, args.minutes)
                ctl.audit(conn, 'cli', 'update-turns-set', 'ok', None, now)
            print(f'{now["turns"]} exit(s) at a time, each turn lasting {now["minutes"]} minutes unless renewed')
            return 0
        got = updatelease.show(conn)
    if args.json:
        print(json.dumps(got, indent=1))
        return 0
    print(f'{got["settings"]["turns"]} exit(s) at a time, each turn lasting {got["settings"]["minutes"]} minutes unless renewed')
    for h in got['halts']:
        print(f'HALTED {h["release"]}: {h["node"]} reported it failed ({h["reason"]}); storageforge-edge updates resume {h["release"]}')
    for t in got['turns']:
        at = time.strftime('%Y-%m-%d %H:%M', time.localtime(t['updated_at']))
        print(f'{t["release"]:<12} {t["node"]:<24} {t["state"]:<9} {at}' + (f'  {t["reason"]}' if t['reason'] else ''))
    return 0


def _file_arg(text: str) -> tuple[str, int, str]:
    dest, _, src = text.partition('=')
    src, _, mode = src.partition(':')
    if not dest or not src:
        raise bundles.BundleError(f'{text!r}: a file is DEST=SRC or DEST=SRC:MODE')
    with open(src, encoding='utf-8') as f:
        return dest, int(mode or '644', 8), f.read()


def _bundle(args, ctl: Controller) -> int:
    files = [_file_arg(f) for f in args.file]
    with ctl.connect() as conn:
        signed = ctl.make_bundle(conn, args.node, files, shlex.split(args.check) if args.check else None,
                                 shlex.split(args.reload) if args.reload else None, _actor())
    print(f'bundle {signed["manifest"]["serial"]} for {args.node}: {len(files)} files, signed; the node takes it at its next pull')
    return 0


def _audit(args, ctl: Controller) -> int:
    with ctl.connect() as conn:
        ok, n, bad = ctl.verify_audit(conn)
    print(f'audit log: {n} entries verify' if ok else f'audit log: BROKEN at entry {bad}, after {n} that verify')
    return 0 if ok else 1


# ── plans and the edge network ──────────────────────────────────────
ALL = frozenset({'view', 'audit', 'change', 'settings'})


def _value(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return text


def _show_plan(plan: dict) -> None:
    print(f'plan {plan["id"]}: {plan["summary"]} ({plan["state"]})')
    for c in plan['changes']:
        print(f'  {c["object"]}')
        keys_ = sorted({*(c['before'] or {}), *(c['after'] or {})})
        for k in keys_:
            b, a = (c['before'] or {}).get(k), (c['after'] or {}).get(k)
            if k == 'code diff' and isinstance(a, list):        # a worker's new version: the unified diff, a line each
                print(f'    {k}:')
                for line in a:
                    print(f'      {line}')
                continue
            print(f'      {k}: {a}' if a == b else f'    - {k}: {b}\n    + {k}: {a}' if c['before'] else f'    + {k}: {a}')


def _applied(done: dict, mobileconfig: str | None = None) -> int:
    _show_plan(done['plan'])
    if done['shown_once'].get('token'):
        print('One-time token, shown only now:', file=sys.stderr)
        print(done['shown_once']['token'])
    dev = done['shown_once'].get('device')
    if dev:
        print(f'The device\'s configuration ({dev["filename"]}), shown only now'
              + (': it holds its private key, kept nowhere else' if dev['private_key_included'] else '') + ':', file=sys.stderr)
        print(dev['conf'], end='')
    dns = done['shown_once'].get('device_dns') or (dev or {}).get('dns')
    if dns:
        print('Its encrypted DNS' + (', with its token, shown only now' if dns['token_included'] else '') + ':', file=sys.stderr)
        print(f'DNS over HTTPS: {dns["doh_url"]}')
        print(f'DNS over TLS:   {dns["dot_host"]} (port {dns["dot_port"]})')
        if mobileconfig:
            with open(os.open(mobileconfig, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
                f.write(dns['mobileconfig'])
            print(f'the Apple profile is in {mobileconfig} (0600)', file=sys.stderr)
        else:
            print('Android:', file=sys.stderr)
            print(dns['android'], end='')
    site = done['shown_once'].get('site_dns')
    if site:
        print(f'The encrypted DNS of {site["site"]}\'s LAN' + (', with the token, shown only now' if site['token_included'] else '') + ':', file=sys.stderr)
        print(f'DNS over HTTPS: {site["doh_url"]}')
        print(f'DNS over TLS:   {site["dot_host"]} (port {site["dot_port"]})')
    if done.get('published'):
        made = done['published'].get('made') or {}
        print(f'published: {", ".join(f"{n} bundle {s}" for n, s in sorted(made.items())) or "no bundle changed"}', file=sys.stderr)
    return 0


_TYPES = {'.js': 'esm', '.mjs': 'esm', '.wasm': 'wasm', '.json': 'json', '.txt': 'text'}


def _worker_module(path: str) -> dict:
    """FILE[:TYPE] as a module: its file name, its type (from the extension unless given), its content (wasm as base64)."""
    from . import compile_workers as cw
    file, _, typ = path.partition(':') if ':' in os.path.basename(path) else (path, '', '')
    name = os.path.basename(file)
    typ = typ or _TYPES.get(os.path.splitext(name)[1].lower(), '')
    if typ not in cw.TYPES:
        raise ValueError(f'{path}: the type is one of {", ".join(cw.TYPES)} (FILE:TYPE), or the file ends .js, .mjs, .wasm, .json or .txt')
    data = Path(file).read_bytes()
    if len(data) > cw.MAX_WORKER_BYTES:
        raise ValueError(f'{path}: over {cw.MAX_WORKER_BYTES // 1024} KiB')
    return {'name': name, 'type': typ, 'content': base64.b64encode(data).decode('ascii') if typ == 'wasm' else data.decode('utf-8')}


def _worker(args, ctl: Controller) -> int:
    """storageforge-edge worker ...: each change is a plan, shown with its diff; --apply applies it at once as cli, otherwise it waits
    for `plan apply ID` or the page."""
    from . import edgeworkers

    def planned(kind, params):
        with ctl.connect() as conn:
            plan = plans.make(ctl, conn, kind, params, _actor(), ALL)
            if not args.apply:
                _show_plan(plan)
                print(f'apply it with: storageforge-edge plan apply {plan["id"]}', file=sys.stderr)
                return 0
            return _applied(plans.apply(ctl, conn, plan['id'], _actor(), ALL, reconfirm='cli'))
    if args.sub == 'add':
        if args.definition:
            d = json.loads(Path(args.definition).read_text())
        else:
            if not args.main:
                raise ValueError('worker add needs --main FILE (or --definition FILE)')
            mods = [_worker_module(args.main)] + [_worker_module(m) for m in args.module or []]
            d = {'main': mods[0]['name'], 'modules': mods, 'compatibility_date': args.compatibility_date,
                 'compatibility_flags': args.flag or [], 'outbound': args.outbound or [],
                 'vars': dict(v.partition('=')[::2] for v in args.var or []),
                 'durable_objects': [dict(zip(('binding', 'class'), o.partition('=')[::2])) for o in args.durable_object or []]}
        return planned('worker-set', {'name': args.name, 'definition': d})
    if args.sub == 'attach':
        return planned('worker-attach', {'resource': args.resource, 'worker': args.worker, 'fail': args.fail,
                                         **({'timeout_ms': args.timeout_ms} if args.timeout_ms else {}),
                                         **({'memory_mb': args.memory_mb} if args.memory_mb else {})})
    if args.sub == 'detach':
        return planned('worker-detach', {'resource': args.resource})
    if args.sub == 'remove':
        return planned('worker-remove', {'name': args.name})
    with ctl.connect() as conn:
        if args.sub == 'list':
            rows = edgeworkers.listing(conn)
            if args.json:
                print(json.dumps(rows, indent=1))
                return 0
            if not rows:
                print('no worker yet: storageforge-edge worker add NAME --main FILE')
            for r in rows:
                print(f'{r["name"]:<24} v{r["version"]:<4} {r["sha256"][:16]}  on: {", ".join(r["resources"]) or "nothing"}'
                      + (f'  outbound: {", ".join(r["outbound"])}' if r['outbound'] else ''))
            return 0
        if args.sub == 'show':
            d = edgeworkers.detail(conn, args.name)
            if not d:
                raise ValueError(f'no worker {args.name}')
            if args.version:
                v = edgeworkers.version_definition(conn, args.name, args.version)
                if not v:
                    raise ValueError(f'worker {args.name} has no version {args.version}')
                d = {**d, 'version': args.version, 'definition': v}
            if args.json:
                print(json.dumps(d, indent=1))
                return 0
            print(f'worker {d["name"]}, version {d["version"]} (newest {d["versions"][0]["version"]}), sha256 {d["sha256"]}')
            for m in d['definition']['modules']:
                print(f'  module {m["name"]} ({m["type"]}{", main" if m["name"] == d["definition"]["main"] else ""})')
            print(f'  outbound: {", ".join(d["definition"]["outbound"]) or "none"}')
            for a in d['attachments']:
                print(f'  on {a["resource"]}: fail {a["fail"]}, {a["timeout_ms"]} ms, {a["memory_mb"]} MiB, exits {", ".join(a["exits"]) or "none"}'
                      + (f', Durable Objects at home on {a["home"]} (epoch {a["epoch"]})' if d['definition']['durable_objects'] else ''))
            for v in d['versions']:
                print(f'  version {v["version"]}  {v["sha256"][:16]}  by {v["created_by"]}  plan {v["plan"]}')
            return 0
        rows = edgeworkers.logs(conn, args.resource, args.exit, args.limit)
        if args.json:
            print(json.dumps(rows, indent=1))
            return 0
        for r in reversed(rows):
            print(f'{time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["at"]))} {r["exit"]:<16} {r["resource"]:<20} {r["level"]:<7} {r["msg"]}')
        return 0


def _dns_client(args, ctl: Controller) -> int:
    """storageforge-edge dns-client ...: the remote devices' encrypted DNS (devicedns.py). set and token are plans, shown with their
    diff; --apply applies them at once as cli. token's answer holds the device's token, shown once."""
    from . import devicedns

    def planned(kind, params):
        with ctl.connect() as conn:
            plan = plans.make(ctl, conn, kind, params, _actor(), ALL)
            if not args.apply:
                _show_plan(plan)
                print(f'apply it with: storageforge-edge plan apply {plan["id"]}', file=sys.stderr)
                return 0
            return _applied(plans.apply(ctl, conn, plan['id'], _actor(), ALL, reconfirm='cli'), getattr(args, 'mobileconfig', None))
    if args.sub == 'set':
        p = {'exit': args.exit}
        for k in ('on', 'publish', 'log_names', 'auth', 'zone', 'keep_days'):
            if getattr(args, k) is not None:
                p[k] = getattr(args, k)
        if args.upstream is not None:
            p['upstream'] = [] if args.upstream == ['none'] else args.upstream
        if args.reset_ca:
            p['ca_reset'] = True
        return planned('dns-client-set', p)
    if args.sub == 'token':
        return planned('dns-client-token', {'device': args.device})
    with ctl.connect() as conn:
        if args.sub == 'names':
            rows = devicedns.names(conn, args.device, args.limit, 'exit')
            if args.json:
                print(json.dumps(rows, indent=1))
                return 0
            for r in reversed(rows):
                print(f'{time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["at"]))} {r["exit"]:<16} {r["device"]:<20} {r["type"]:<5} {r["rcode"]:<3} {r["name"]}')
            return 0
        data = devicedns.listing(conn)
        if args.json:
            print(json.dumps(data, indent=1))
            return 0
        if not data['exits']:
            print('no exit has a client network yet: add a device first')
        for x in data['exits']:
            print(f'exit {x["exit"]}')
            for k, v in x['text'].items():
                print(f'  {k}: {v}')
        for c in data['counts']:
            print(f'  {c["exit"]:<16} {c["device"]:<20} {c["queries"]} questions, {c["nxdomain"]} NXDOMAIN, {c["refused"]} refused, '
                  f'{c["servfail"]} failed')
        return 0


def _site_dns(args, ctl: Controller) -> int:
    """storageforge-edge site-dns ...: a site's encrypted DNS for its LAN (sitedns.py). Changes are plans (plan new dns-site-set)."""
    from . import devicedns, sitedns
    with ctl.connect() as conn:
        if args.sub == 'setup':
            if not sitedns.of(conn, args.site)['on']:
                print(f'site {args.site} has no DNS on', file=sys.stderr)
                return 1
            with store.tx(conn):
                x = sitedns.setup(conn, args.site)
            if args.json:
                print(json.dumps(x, indent=1))
                return 0
            print(f'DHCP: {x["dhcp"]}\nDNS over HTTPS: {x["doh_url"]}\nDNS over TLS:   {x["dot_host"]} (port {x["dot_port"]})')
            if x['ca_pem']:
                print(x['ca_pem'], end='')
            if x['ca_problem']:
                print(x['ca_problem'], file=sys.stderr)
            if x['pair_note']:
                print(x['pair_note'])
            return 0
        data = sitedns.listing(conn)
        if args.json:
            print(json.dumps(data, indent=1))
            return 0
        for x in data['sites']:
            print(f'site {x["site"]}: {x["state"]}')
            for k, v in x['text'].items():
                print(f'  {k}: {v}')
        for c in devicedns.counts(conn, int(time.time()) - devicedns.KEEP_MAX * 86400, 'site'):
            print(f'  {c["exit"]:<16} {c["device"]:<20} {c["queries"]} questions, {c["nxdomain"]} NXDOMAIN, {c["refused"]} refused, '
                  f'{c["servfail"]} failed')
        return 0


def _plan_cmd(args, ctl: Controller) -> int:
    with ctl.connect() as conn:
        if args.sub == 'list':
            rows = plans.listing(conn)
            if args.json:
                print(json.dumps(rows, indent=1))
            for r in [] if args.json else rows:
                print(f'{r["id"]:>5} {r["state"]:<10} {r["kind"]:<16} {r["summary"]}')
            return 0
        if args.sub == 'new':
            params = {}
            for item in args.set or []:
                k, sep, v = item.partition('=')
                if not sep or not k:
                    raise plans.PlanError(f'{item!r}: a parameter is KEY=VALUE')
                params[k] = _value(v)
            plan = plans.make(ctl, conn, args.kind, params, _actor(), ALL)
            if not args.apply:
                _show_plan(plan)
                print(f'apply it with: storageforge-edge plan apply {plan["id"]}', file=sys.stderr)
                return 0
            return _applied(plans.apply(ctl, conn, plan['id'], _actor(), ALL, reconfirm='cli'))
        if args.sub == 'apply':
            return _applied(plans.apply(ctl, conn, args.id, _actor(), ALL, reconfirm='cli'))
        _show_plan(plans.discard(ctl, conn, args.id, _actor(), ALL))
        return 0


def _net(args, ctl: Controller) -> int:
    with ctl.connect() as conn:
        if args.sub == 'create':
            with store.tx(conn):
                network = edgenet.create(conn, args.range, args.port, args.avoid or ())
                ctl.audit(conn, _actor(), 'net-create', 'ok', None, {'range': network['range'], 'port': network['port'], 'iface': network['iface']})
            print(f'the edge network: {network["range"]}, interface {network["iface"]}, UDP port {network["port"]}')
            return 0
        if args.sub == 'publish':
            made = ctl.publish(conn, _actor())['made']
            print(f'published: {", ".join(f"{n} bundle {s}" for n, s in sorted(made.items())) or "no bundle changed"}')
            return 0
        if args.sub == 'endpoint':
            params = {'name': args.exit, 'endpoint': args.endpoint}
            if args.controller is not None:
                params['controller_endpoint'] = '' if args.controller == '-' else args.controller
            return _applied(plans.apply(ctl, conn, plans.make(ctl, conn, 'exit-endpoint', params, _actor(), ALL)['id'],
                                        _actor(), ALL, reconfirm='cli'))
        if args.sub == 'ranges':
            # for a deploy on this host: the edge network's range and the remote devices' (comma-separated, nothing when none), which
            # the host's guard of the page's port lets in besides the address it is published on
            network, clients = edgenet.load(conn), edgedevices.load(conn)
            print(', '.join(r for r in ((network or {}).get('range'), (clients or {}).get('range')) if r))
            return 0
        if args.sub == 'renew-psk':
            plan = plans.make(ctl, conn, 'net-renew', {'node': args.node} if args.node else {}, _actor(), ALL)
            return _applied(plans.apply(ctl, conn, plan['id'], _actor(), ALL, reconfirm='cli'))
        st = edgenet.status(conn)
    if args.json:
        print(json.dumps(st, indent=1))
        return 0
    if not st['network']:
        print('there is no edge network yet: it is made when the first node enrols (or storageforge-edge net create)')
        return 0
    n = st['network']
    print(f'{n["range"]}  interface {n["iface"]}  UDP port {n["port"]}  controller '
          + (f'{n["controller"]}:{n["api_port"]}' if n.get('controller') else 'not on it yet (its link has not joined)'))
    for m in st['members']:
        print(f'  {m["name"]:<20} {m["kind"] or "?":<5} {m["address"]:<15} {m["endpoint"] or "-":<24} peers: {", ".join(m["peers"]) or "none"}'
              + ('' if m['seal_key'] else '  (no seal key: enrol it again)'))
    for p in st['pairs']:
        print(f'  pair {" and ".join(p["ends"])}: ' + (f'preshared key, generation {p["gen"]}' if p['psk'] else f'no preshared key: {p["why"]}'))
    return 0


def _exits(args, ctl: Controller) -> int:
    from . import exithealth
    if args.sub in ('drain', 'undrain'):
        with ctl.connect() as conn:
            return _applied(plans.apply(ctl, conn, plans.make(ctl, conn, 'exit-drain', {'exit': args.exit, 'drain': args.sub == 'drain'},
                                                              _actor(), ALL)['id'], _actor(), ALL, reconfirm='cli'))
    if args.sub == 'check':
        exithealth.witness(ctl)
        out = exithealth.tick(ctl)
        print(json.dumps({k: v for k, v in out.items() if k != 'alerts'}, indent=1, default=str))
        return 0
    with ctl.connect() as conn:
        rows = exithealth.exits_view(conn)
        sets = {r[0]: json.loads(r[1]) for r in conn.execute('SELECT resource, exits_json FROM edge_failover').fetchall()}
    if args.json:
        print(json.dumps({'exits': rows, 'records': sets}, indent=1))
        return 0
    if not rows:
        print('no exit is enrolled yet')
    for x in rows:
        print(f'{x["name"]:<20} {x["health"]:<9} {x["endpoint"] or "(no public address)":<22} heard {x["heard_age"] if x["heard_age"] is not None else "never"} s ago'
              + ('  nameserver' if x['nameserver'] else '') + ('  DRAINED' if x['drained'] else ''))
        for r in x['resources']:
            print(f'    {r["resource"]:<24} {r["role"]:<8} {r["health"]:<8} {"in DNS" if r["in_dns"] else "not in DNS":<11} {r["why"] or ""}')
    return 0


def _site(args, ctl: Controller) -> int:
    def now_(kind, params):
        with ctl.connect() as conn:
            return _applied(plans.apply(ctl, conn, plans.make(ctl, conn, kind, params, _actor(), ALL)['id'], _actor(), ALL, reconfirm='cli'))
    if args.sub == 'add':
        return now_('site-add', {'name': args.name, 'host': args.host, 'allowed': args.allow or []})
    if args.sub == 'allow':
        return now_('site-allow', {'name': args.name, 'allowed': args.targets})
    if args.sub == 'retire':
        return now_('site-retire', {'name': args.name})
    if args.sub == 'exit':
        exits = [{'exit': x, 'role': 'active'} for x in args.exits if x] + [{'exit': x, 'role': 'standby'} for x in args.standby or [] if x] \
            + [{'exit': x, 'role': 'drain'} for x in args.drain or [] if x]
        return now_('resource-exit', {'name': args.resource, 'exits': exits})
    if args.sub == 'target':
        return now_(f'target-{args.op}', {'resource': args.resource, 'site': args.site, 'address': args.address, 'port': args.port})
    with ctl.connect() as conn:
        rows = edgesites.listing(conn)
    if args.json:
        print(json.dumps(rows, indent=1))
        return 0
    if not rows:
        print('no sites yet: storageforge-edge site add NAME --allow ADDRESS:PORT')
    for s in rows:
        print(f'{s["name"]:<20} {s["state"]:<8} {s["address"] or "-":<15} exits: {", ".join(s["exits"]) or "none"}; '
              f'allows: {", ".join(s["allowed"]) or "nothing yet"}')
        for t in s['targets']:
            print(f'    {t["resource"]:<16} {edgesites.target_text(t["address"], t["port"], t["proto"]):<28} listens on {t["listen_port"]}'
                  f', from {", ".join(t["exits"]) or "no exit yet"}')
    return 0


# ── TLS ─────────────────────────────────────────────────────────────
def _tls(args, ctl: Controller) -> int:
    if args.sub == 'use':
        fp = tls.use(ctl.tls_dir, args.cert, args.key)
    elif args.sub == 'renew':
        with ctl.connect() as conn:
            domain = store.get_setting(conn, 'domain')
        fp = tls.make_self_signed(ctl.tls_dir, tls.names_here([*args.tls_name, *([domain] if domain else [])]))
    elif args.sub == 'check':
        result = tls.check(args.address or os.environ.get('STORAGEFORGE_EDGE_CHECK_ADDRESS') or _url(args.listen).split('//')[1].rstrip('/'))
        with ctl.connect() as conn, store.tx(conn):
            tls.keep_check(conn, result)
        word = {True: 'post-quantum', False: 'CLASSICAL'}.get(result['hybrid'], 'not known')
        print(f'{result["address"]}: {word}{" (" + result["group"] + ")" if result["group"] else ""}: {result["note"]}')
        return 0 if result['hybrid'] else 1
    if args.sub in ('use', 'renew'):
        with ctl.connect() as conn, store.tx(conn):
            ctl.audit(conn, _actor(), 'tls-cert', 'ok', None, {'sha256': fp, 'self_signed': args.sub == 'renew'})
        print('restart the proxy and serve (docker compose restart) to take it; nodes pin it again by the controller\'s signature', file=sys.stderr)
    cert = tls.info(ctl.tls_dir)
    if getattr(args, 'json', False):
        print(json.dumps(cert, indent=1))
        return 0
    print(f'SHA-256  {cert["sha256_colons"]}')
    print(f'key      {cert["algorithm"]} ({"self-signed" if cert["self_signed"] else cert["subject"]})')
    print(f'names    {", ".join(cert["names"]) or "none"}')
    print(f'until    {time.strftime("%Y-%m-%d", time.gmtime(cert["not_after"]))}')
    return 0


def _crypto(args, ctl: Controller) -> int:
    with ctl.connect() as conn:
        inv = inventory.inventory(ctl, conn)
    if args.json:
        print(json.dumps(inv, indent=1))
        return 0
    for r in inv['rows']:
        print(f'{r["status"]:<20} {r["area"]:<10} {r["item"]}: {r["mechanism"]}')
        for line in (r['detail'], f'To do: {r["action"]}' if r['action'] else ''):
            if line:
                print(f'{"":<20} {line}')
    return 0


# ── backup and restore ──────────────────────────────────────────────
def _passphrase(args, confirm: bool) -> bytes | None:
    if args.passphrase_file:
        with open(args.passphrase_file, 'rb') as f:
            return f.readline().rstrip(b'\r\n')
    if getattr(args, 'recipient', None) or getattr(args, 'identity', None):
        return None
    first = getpass.getpass(f'Backup passphrase ({backup.MIN_PASSPHRASE} characters or more): ')
    if confirm and getpass.getpass('The same again: ') != first:
        raise backup.BackupError('the two passphrases are not the same')
    return first.encode()


def _backup(args, ctl: Controller) -> int:
    done = backup.backup(ctl, args.out, _actor(), _passphrase(args, True), args.recipient or (), args.allow_classical_recipient)
    print(f'{args.out}: {done["size"]} bytes, {done["encryption"]}, controller {done["manifest"]["controller"][:16]}…')
    if done['encryption'] == 'age-classical':
        print('recorded as a classical exception: make the next one for an age1pq1… recipient (age-keygen -pq)', file=sys.stderr)
    return 0


def _restore(args) -> int:
    done = backup.restore(args.data, args.file, _actor(), _passphrase(args, False), args.identity, args.force)
    m = done['manifest']
    print(f'restored controller {m["controller"][:16]}…, backed up {time.strftime("%Y-%m-%d %H:%M", time.localtime(m["created_at"]))}')
    if done['replaced']:
        print(f'what was there is kept in {done["replaced"]}')
    if not done['audit_ok']:
        print(f'the restored audit log does NOT verify (entry {done["audit_bad"]})', file=sys.stderr)
        return 1
    return 0


# ── monitoring and alerts ───────────────────────────────────────────
def _monitor(args, ctl: Controller) -> int:
    with ctl.connect() as conn:
        out = {'resources': monitor.resources(conn), 'nodes': monitor.health(conn)}
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0
    for r in out['resources']:
        d = r['day']
        print(f'{r["name"]:<20} 24h: {d["requests"]} requests, {d["errors_4xx"] + d["errors_5xx"]} errors, {d["denied"]} refused by a rule, '
              f'{d["waf_blocks"]} WAF blocks')
    now = int(time.time())
    for n in out['nodes']:
        pull = f'{now - n["last_pull"]} s ago' if n['last_pull'] else 'never'
        shakes = ', '.join(f'{h["peer"]} {h["age"]} s' if h['age'] is not None else f'{h["peer"]} never' for h in n['handshakes']) or 'none'
        print(f'{n["kind"]:<5} {n["name"]:<20} last pull {pull}, serial {n["applied"]}/{n["made"]}, handshakes: {shakes}')
    return 0


def _alerts(args, ctl: Controller) -> int:
    if args.sub == 'secret':
        value = sys.stdin.readline().strip() if not sys.stdin.isatty() else getpass.getpass(f'{args.name} (empty: remove it): ')
        monitor.set_secret(ctl, args.name, value)
        print(f'{args.name} {"set" if value else "removed"}')
        with ctl.connect() as conn, store.tx(conn):
            ctl.audit(conn, _actor(), 'alerts-secret', 'ok', args.name, {'set': bool(value)})
        return 0
    with ctl.connect() as conn:
        if args.sub == 'check':
            print(json.dumps(monitor.tick(ctl), indent=2, sort_keys=True))
            return 0
        if args.sub == 'test':
            said = monitor.notify(ctl, conn, {'key': 'test', 'kind': 'test', 'subject': 'test', 'level': 'note', 'title': 'Test alert',
                                              'text': 'A test of where alerts are sent. Nothing is wrong.'}, 'open')
            print('\n'.join(said))
            return 0 if any(x.endswith(': sent') for x in said) else 1
        rows = monitor.listing(conn)
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True))
        return 0
    for a in rows:
        state = 'cleared' if a['cleared_at'] else 'open'
        print(f'{state:<8} {a["level"]:<5} {a["key"]}: {a["text"]}')
    return 0


# ── serving ─────────────────────────────────────────────────────────
MAX_WHY = 300


def _why(exc: Exception) -> str:
    """An error in one short line that quotes no file. Only these errors' own words are used: a YAML error quotes the line it stopped
    at (in the users file, a password's hash), and a KeyError or a plain ValueError what it was given. Of any other error: its type,
    the line of the file for a YAML one, and where in this code it came up."""
    if isinstance(exc, (edgenet.NetError, bundles.BundleError, seal.SealError, sqlite3.Error, OSError)):
        text = (str(exc).splitlines() or [''])[0]
        return ''.join(ch if ch.isprintable() else '?' for ch in text)[:MAX_WHY] or type(exc).__name__
    mark = getattr(exc, 'problem_mark', None)
    ours = [f for f in traceback.extract_tb(exc.__traceback__) if 'storageforge_' in os.path.dirname(f.filename)]
    return (type(exc).__name__ + (f' at line {mark.line + 1} of the file it read' if mark else '')
            + (f' ({os.path.basename(ours[-1].filename)}:{ours[-1].lineno})' if ours else ''))[:MAX_WHY]


def _compile_at_start(ctl: Controller, told: set[str] | None = None) -> bool:
    """The nodes' files compiled again by this code, a bundle only where they changed (publish.at_start). False when that failed:
    serving goes on, and the upkeep calls it again every minute until it has worked, so no node is left with what the old code wrote.
    told: the errors those later tries have said, each one said once (_why)."""
    from . import publish
    try:
        with ctl.connect() as conn:
            done = publish.at_start(ctl, conn, again=told is not None)
    except Exception as exc:        # noqa: BLE001 -- said, and tried again in a minute
        if told is not None:
            why = _why(exc)
            if why not in told:
                told.add(why)
                print(f'storageforge-edge: the bundles are still not compiled again, tried every minute: {why}', file=sys.stderr)
            return False
        print(f'storageforge-edge: the bundles were not compiled again at start: {exc}', file=sys.stderr)
        return False
    said = f'not published ({done["failed"]})' if done.get('failed') else \
        ('new bundles for ' + ', '.join(sorted(done['made'])) if done['made'] else 'no bundle changed')
    print(f'storageforge-edge: the nodes\' files compiled again at start: {said}', file=sys.stderr)
    return not done.get('failed')


def _serve(args, ctl: Controller) -> int:
    from .app import create_app
    compiled = _compile_at_start(ctl)        # before anything answers
    host, port = _split(args.listen)
    server = tls.make_server(host, port, ctl.tls_dir, create_app(ctl), internal=args.internal)
    if args.nodes_listen:
        # the nodes' own listener: their routes only, on the certificate they pin (never the internal one), for the link to forward to
        nhost, nport = _split(args.nodes_listen)
        nodes_server = tls.make_server(nhost, nport, ctl.tls_dir, create_app(ctl, nodes_only=True), internal=False)
        threading.Thread(target=nodes_server.serve_forever, daemon=True).start()
        print(f'storageforge-edge: the nodes\' listener on https://{args.nodes_listen}', file=sys.stderr)
    link_file = os.environ.get('STORAGEFORGE_EDGE_LINK_TOKEN_FILE')
    if link_file:
        # the controller's own link joins with a token written for it here (on a volume only the two share); refreshed every minute
        try:
            said = bootstrap.link_token(ctl, link_file, int(time.time()))
            print(f'storageforge-edge: the link\'s token: {"its link has joined" if said == "enrolled" else said} ({link_file})', file=sys.stderr)
        except (OSError, tokens.TokenError) as exc:
            print(f'storageforge-edge: the link\'s token could not be written: {exc}', file=sys.stderr)
    print(f'storageforge-edge on https://{args.listen}{" (behind the proxy)" if args.internal else ""}, key {ctl.fingerprint[:16]}…, '
          f'certificate SHA-256 {tls.colons(ctl.tls_fingerprint)}', file=sys.stderr)
    check_at = args.check_address or os.environ.get('STORAGEFORGE_EDGE_CHECK_ADDRESS') or _url(args.listen).split('//')[1].rstrip('/')

    def self_check():
        # behind the proxy, the proxy starts after this does: asked again every 15 s, for 5 minutes, until it answers
        time.sleep(args.check_after)
        for _ in range(20):
            try:
                result = tls.check(check_at)
                if result['hybrid'] is not None:
                    with ctl.connect() as conn, store.tx(conn):
                        tls.keep_check(conn, result)
                    print(f'TLS at {check_at}: {result["group"]} ({result["note"]})', file=sys.stderr)
                    return
            except Exception as exc:        # a check that cannot run says so and serving goes on
                print(f'TLS: not checked ({exc})', file=sys.stderr)
                return
            time.sleep(15)
        print(f'TLS at {check_at}: not checked ({result["note"]}); storageforge-edge tls check asks again', file=sys.stderr)
    threading.Thread(target=self_check, daemon=True).start()

    def upkeep():
        # the retention (14 days) and the alerts, every minute (monitor.tick); a failure is said and the next minute tries again.
        # The bundles too, while the compile at start has not worked
        nonlocal compiled
        told = set()
        while True:
            time.sleep(monitor.TICK)
            compiled = compiled or _compile_at_start(ctl, told)
            try:
                monitor.tick(ctl)
            except Exception as exc:        # noqa: BLE001
                print(f'monitor: {exc}', file=sys.stderr)
            try:
                now_ = int(time.time())
                with ctl.connect() as conn:
                    with store.tx(conn):
                        gone = bootstrap.prune(ctl, conn, now_)
                    if gone:
                        ctl.publish(conn, 'system', quiet=True)
                if link_file:
                    bootstrap.link_token(ctl, link_file, now_)
            except Exception as exc:        # noqa: BLE001
                print(f'the edge network: {exc}', file=sys.stderr)
    def failover():
        # each exit's health, and the records that follow it, every 15 seconds (exithealth.tick): applied at once, audited, alerted
        from . import exithealth
        while True:
            time.sleep(exithealth.every())
            try:
                exithealth.tick(ctl)
            except Exception as exc:        # noqa: BLE001
                print(f'exit health: {exc}', file=sys.stderr)
    def witness():
        # the controller's own probes of the exits, so that one exit's word is never all there is (exithealth.witness). In a thread of
        # its own: exits that do not answer take a while to time out, and the failover does not wait for that
        from . import exithealth
        while True:
            pause = exithealth.DEFAULTS['probe_every']
            try:
                exithealth.witness(ctl)
                with ctl.connect() as conn:
                    pause = exithealth.settings(conn)['probe_every']
            except Exception as exc:        # noqa: BLE001
                print(f'exit probes: {exc}', file=sys.stderr)
            time.sleep(pause)
    if not args.no_upkeep:
        threading.Thread(target=witness, daemon=True).start()
        threading.Thread(target=upkeep, daemon=True).start()
        threading.Thread(target=failover, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _healthcheck(args, ctl: Controller) -> int:
    want = tls.fingerprint_of(tls.load_cert(ctl.tls_dir / (tls.INTERNAL_CERT if args.internal else tls.CERT)))
    host, port = _split(args.listen)
    host = '127.0.0.1' if host in ('0.0.0.0', '::') else host
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    conn = http.client.HTTPSConnection(host, port, timeout=4, context=ctx)
    try:
        conn.connect()
        if hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != want:
            print('unhealthy: the server answers with another certificate than the data folder\'s', file=sys.stderr)
            return 1
        conn.request('GET', '/api/v1/health')
        resp = conn.getresponse()
        ok = resp.status == 200 and json.loads(resp.read(65536)).get('fingerprint') == ctl.fingerprint
    except (OSError, ValueError, socket.timeout) as exc:
        print(f'unhealthy: {exc}', file=sys.stderr)
        return 1
    finally:
        conn.close()
    print('healthy' if ok else 'unhealthy: another controller answers')
    return 0 if ok else 1


def _way_args(p) -> None:
    p.add_argument('--endpoint', help='an exit: the public address[:port] this controller calls it at, to enrol over the edge network')
    p.add_argument('--controller-endpoint', help='an exit on this controller\'s host or behind its NAT: the address[:port] it is called at instead')
    p.add_argument('--via', help='a site: the enrolled exit it joins through (default: the first by name)')


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog='storageforge-edge', description='SF Edge (alias SFProxy): the edge controller.')
    p.add_argument('--data', help=f'the data folder (default $STORAGEFORGE_EDGE_DATA or {controller.DEFAULT_DATA})')
    sub = p.add_subparsers(dest='cmd', required=True)
    ini = sub.add_parser('init', help='make the data folder, its keys, certificates and database, and the sign-in service\'s configuration')
    ini.add_argument('--domain', default=os.environ.get('STORAGEFORGE_EDGE_DOMAIN') or None,
                     help='the name browsers and nodes reach this controller by (default $STORAGEFORGE_EDGE_DOMAIN); the sign-in needs one')
    ini.add_argument('--port', type=int, default=int(os.environ.get('STORAGEFORGE_EDGE_PORT') or 0) or None,
                     help='the port they reach it on (default $STORAGEFORGE_EDGE_PORT, else 443)')
    ini.add_argument('--role-groups', help='group=role,...: which groups of the sign-in service give which role '
                     '(default edge-admins=admin,edge-operators=operator,edge-viewers=viewer)')
    ini.add_argument('--display-name', help='the name the page and the sign-in portal show (default: none, and no name is shown)')
    ini.add_argument('--logo', help='a PNG the page and the portal show (default: none)')
    ini.add_argument('--favicon', help='a PNG or ICO for the browser tab (default: a transparent one)')
    ini.add_argument('--admin', help='make the first user of the sign-in service with this username, in the admin group (asks for the password)')
    ini.add_argument('--admin-email', help='their email address (the sign-in service wants one; default NAME@localhost.invalid)')
    ini.add_argument('--password-stdin', action='store_true', help='read the admin\'s password from one line of standard input')
    ini.add_argument('--tls-name', action='append', default=[], help='a name or address for the self-signed certificate (repeat it)')

    au = sub.add_parser('authelia', help='the sign-in service (Authelia): its users file and configuration').add_subparsers(dest='sub', required=True)
    usr = au.add_parser('user', help='its users (break-glass: works with it down)').add_subparsers(dest='usub', required=True)
    ua = usr.add_parser('add', help='add a user (asks for the password)')
    ua.add_argument('name')
    ua.add_argument('--role', choices=access.ROLES, help='put them in the group mapped to this role')
    ua.add_argument('--group', action='append', help='put them in this group (repeat it)')
    ua.add_argument('--email')
    ua.add_argument('--password-stdin', action='store_true')
    usr.add_parser('list', help='list them').add_argument('--json', action='store_true')
    usr.add_parser('remove', help='remove a user').add_argument('name')
    up = usr.add_parser('passwd', help='set a user\'s password')
    up.add_argument('name')
    up.add_argument('--password-stdin', action='store_true')
    au.add_parser('codes', help='the one-time codes it wrote, which registering a second factor asks for')
    ai = au.add_parser('idle', help='the minutes without input after which the open page signs out')
    ai.add_argument('--minutes', type=int, help=f'set them: {authelia.IDLE_RANGE[0]} to {authelia.IDLE_RANGE[1]} (default {authelia.IDLE_MINUTES})')
    lg = sub.add_parser('login', help='the people who sign in to published resources (each exit\'s portal)').add_subparsers(dest='sub', required=True)
    lu = lg.add_parser('user', help='add, list, remove them or set a password; each change is sent to the exits at once').add_subparsers(dest='usub', required=True)
    la = lu.add_parser('add', help='add one (asks for the password)')
    la.add_argument('name')
    la.add_argument('--group', action='append', required=True, help='a group of theirs, which require-group rules name (repeat it)')
    la.add_argument('--email')
    la.add_argument('--display', help='the name the portal greets them with')
    la.add_argument('--password-stdin', action='store_true')
    lu.add_parser('list', help='list them').add_argument('--json', action='store_true')
    lu.add_parser('remove', help='remove one').add_argument('name')
    lp = lu.add_parser('passwd', help='set a password')
    lp.add_argument('name')
    lp.add_argument('--password-stdin', action='store_true')
    au.add_parser('config', help='make its configuration again from the settings')

    br = sub.add_parser('brand', help='the display name and images').add_subparsers(dest='sub', required=True)
    bs = br.add_parser('set', help='set them (white-label: nothing is shown that is not set here)')
    bs.add_argument('--display-name')
    bs.add_argument('--logo')
    bs.add_argument('--no-logo', action='store_true')
    bs.add_argument('--favicon')
    bs.add_argument('--no-favicon', action='store_true')

    tok = sub.add_parser('token', help='enrolment tokens').add_subparsers(dest='sub', required=True)
    new = tok.add_parser('new', help='a one-time token for a node, shown once')
    new.add_argument('--kind', required=True, choices=tokens.NODE_KINDS)
    new.add_argument('--name', required=True)
    new.add_argument('--replace', action='store_true', help='re-enrol a node that is enrolled already (its keys are pinned anew)')
    _way_args(new)
    lk = sub.add_parser('link', help='this controller\'s own link to the edge network (the compose file\'s link service)').add_subparsers(dest='sub', required=True)
    lk.add_parser('token', help='write the link\'s one-time token to a file while it has not joined (the entrypoint does)').add_argument('--file', required=True)
    lk.add_parser('wait', help='wait until the controller is on the edge network').add_argument('--seconds', type=float, default=120)
    adm = sub.add_parser('admin', help='main controllers that manage this one by signed requests').add_subparsers(dest='sub', required=True)
    adm.add_parser('token', help='a one-time token a main controller adopts this one with, shown once').add_argument('name')
    atr = adm.add_parser('trust', help='trust a main controller\'s public key (a deploy does this)')
    atr.add_argument('name')
    atr.add_argument('--key-file', required=True, help='its public key as JSON, or - for standard input')
    adm.add_parser('list', help='who is trusted').add_argument('--json', action='store_true')
    adm.add_parser('remove', help='trust one no longer (its device, if it has one, is revoked)').add_argument('name')
    acd = adm.add_parser('client-device', help='a main controller\'s own way in: its host\'s WireGuard device on an exit\'s client network '
                                               '(a deploy does this)')
    acd.add_argument('name')
    acd.add_argument('--exit', required=True)
    acd.add_argument('--public-key', required=True)
    acd.add_argument('--psk-file', required=True, help='its preshared key, or - for standard input')
    acd.add_argument('--wait', type=float, default=300, help='seconds to wait for the exit to have joined')
    ntk = sub.add_parser('node-token', help='for a deploy on this host: the token of a node that runs here too, on stdout only')
    ntk.add_argument('name')
    ntk.add_argument('--kind', required=True, choices=tokens.NODE_KINDS)
    ntk.add_argument('--allow', action='append', default=[], help='a site\'s allow list, when it is added now (repeat it)')
    _way_args(ntk)
    sub.add_parser('ident', help='for a deploy: the key fingerprint, the certificate\'s SHA-256 and the edge network\'s port, on one line')
    kit = sub.add_parser('kit', help='the wizard without a main controller: compose files with tokens, and a Proxmox host\'s nftables lines')
    kit.add_argument('--answers', required=True, help='the answers, as JSON (docs/edge-standalone.md)')
    kit.add_argument('--apply', action='store_true', help='apply the plan at once and print the files (shown once)')
    upd = sub.add_parser('updates', help='the exits\' update turns: one exit at a time installs a new release').add_subparsers(dest='sub', required=True)
    upd.add_parser('show', help='the turns of each release and the rollouts halted').add_argument('--json', action='store_true')
    upd.add_parser('resume', help='resume the halted rollout of a release').add_argument('release', help='X.Y.Z, as show says it')
    ups = upd.add_parser('set', help='how many exits may install at once, and how long a turn lasts unless renewed')
    ups.add_argument('--turns', type=int, help='exits at once (default 1)')
    ups.add_argument('--minutes', type=int, help='minutes a turn lasts (default 60): an exit that dies mid-update holds it no longer')
    nodes = sub.add_parser('nodes', help='enrolled nodes').add_subparsers(dest='sub', required=True)
    nodes.add_parser('list', help='list them').add_argument('--json', action='store_true')
    bun = sub.add_parser('bundle', help='config bundles').add_subparsers(dest='sub', required=True)
    bnew = bun.add_parser('new', help='the next signed bundle for a node')
    bnew.add_argument('--node', required=True)
    bnew.add_argument('--file', action='append', default=[], help='DEST=SRC[:MODE]: DEST relative to the node\'s root, MODE octal')
    bnew.add_argument('--check', help='the command that checks the new files before they are swapped in ({staging} is their folder)')
    bnew.add_argument('--reload', help='the command run once they are in')
    wk = sub.add_parser('worker', help='edge functions: add, list, show, attach, detach, remove, logs').add_subparsers(dest='sub', required=True)
    wa = wk.add_parser('add', help='a worker, or its next version: a plan with its code diff (--apply: applied at once)')
    wa.add_argument('name')
    wa.add_argument('--main', help='the main module, an ES module (.js or .mjs)')
    wa.add_argument('--module', action='append', help='another module, FILE[:esm|wasm|json|text]')
    wa.add_argument('--definition', help='the whole definition as JSON instead (main, modules, compatibility_date, ...)')
    wa.add_argument('--compatibility-date', default='2025-09-01')
    wa.add_argument('--flag', action='append', help='a compatibility flag')
    wa.add_argument('--var', action='append', help='a text binding NAME=VALUE (no secret: the code and its vars are shown to viewers)')
    wa.add_argument('--outbound', action='append', help='a host its fetch() may reach, name[:port]; nothing else is reachable')
    wa.add_argument('--durable-object', action='append', help='a Durable Object namespace BINDING=Class')
    wa.add_argument('--apply', action='store_true')
    wk.add_parser('list', help='the workers and where each runs').add_argument('--json', action='store_true')
    ws = wk.add_parser('show', help='a worker: its modules, attachments and versions')
    ws.add_argument('name')
    ws.add_argument('--version', type=int)
    ws.add_argument('--json', action='store_true')
    wt = wk.add_parser('attach', help='run a worker on a resource (a plan)')
    wt.add_argument('resource')
    wt.add_argument('worker')
    wt.add_argument('--fail', choices=('closed', 'open'), default='closed',
                    help='when it fails: closed answers 503 (the default), open passes the request straight to the targets')
    wt.add_argument('--timeout-ms', type=int)
    wt.add_argument('--memory-mb', type=int)
    wt.add_argument('--apply', action='store_true')
    wd = wk.add_parser('detach', help='take a resource\'s worker off it (a plan)')
    wd.add_argument('resource')
    wd.add_argument('--apply', action='store_true')
    wr = wk.add_parser('remove', help='remove a worker that runs nowhere, and its versions (a plan)')
    wr.add_argument('name')
    wr.add_argument('--apply', action='store_true')
    wl = wk.add_parser('logs', help='what workers wrote to their console and their errors, newest last')
    wl.add_argument('--resource')
    wl.add_argument('--exit')
    wl.add_argument('--limit', type=int, default=100)
    wl.add_argument('--json', action='store_true')
    dc = sub.add_parser('dns-client', help='the remote devices\' encrypted DNS (DNS over HTTPS and over TLS): show, set, token, names')
    dcs = dc.add_subparsers(dest='sub', required=True)
    dcs.add_parser('show', help='each exit\'s setting and the counts').add_argument('--json', action='store_true')
    dset = dcs.add_parser('set', help='turn it on or off on an exit, publish it, its name, who, logging (a plan)')
    dset.add_argument('exit')
    dset.add_argument('--on', dest='on', action='store_const', const=True, help='on, on the exit\'s client address')
    dset.add_argument('--off', dest='on', action='store_const', const=False)
    dset.add_argument('--publish', dest='publish', action='store_const', const=True, help='also on its public address (needs auth token)')
    dset.add_argument('--no-publish', dest='publish', action='store_const', const=False)
    dset.add_argument('--zone', help='the name is dns.ZONE: edge.internal (the default) or a domain kept here')
    dset.add_argument('--auth', choices=('token', 'tunnel'), help='a device\'s token (the default), or the tunnel only (client address)')
    dset.add_argument('--log-names', dest='log_names', action='store_const', const=True, help='log every name asked, not only counts')
    dset.add_argument('--no-log-names', dest='log_names', action='store_const', const=False)
    dset.add_argument('--keep-days', type=int, help='how long its log is kept, 1 to 14 days')
    dset.add_argument('--upstream', action='append', help='ADDRESS#NAME: other names over DNS over TLS (repeat, up to 3; none to clear)')
    dset.add_argument('--reset-ca', action='store_true', help='forget the exit\'s pinned authority: the next one it reports is checked and pinned')
    dset.add_argument('--apply', action='store_true')
    dtok = dcs.add_parser('token', help='a device\'s new token and its setup, shown once (a plan)')
    dtok.add_argument('device')
    dtok.add_argument('--mobileconfig', help='write the Apple profile to this file (0600) instead of printing the Android line')
    dtok.add_argument('--apply', action='store_true')
    dnm = dcs.add_parser('names', help='the names asked, where an exit logs them, newest last')
    dnm.add_argument('--device')
    dnm.add_argument('--limit', type=int, default=200)
    dnm.add_argument('--json', action='store_true')
    sd = sub.add_parser('site-dns', help='a site\'s encrypted DNS for its LAN: show, setup').add_subparsers(dest='sub', required=True)
    sd.add_parser('show', help='each site\'s setting and the counts').add_argument('--json', action='store_true')
    sds = sd.add_parser('setup', help='what the LAN\'s devices and DHCP are set to, and the connector\'s own authority')
    sds.add_argument('site')
    sds.add_argument('--json', action='store_true')
    pl = sub.add_parser('plan', help='the page\'s plans, from the host').add_subparsers(dest='sub', required=True)
    pn = pl.add_parser('new', help='make a plan (and with --apply, apply it at once)')
    pn.add_argument('kind', choices=plans.KINDS)
    pn.add_argument('--set', action='append', help='KEY=VALUE: a parameter of the plan (a JSON value, or text); repeat it')
    pn.add_argument('--apply', action='store_true', help='apply it at once, as cli (break-glass: no second factor is asked for here)')
    pl.add_parser('list', help='the plans').add_argument('--json', action='store_true')
    pl.add_parser('apply', help='apply a plan').add_argument('id', type=int)
    pl.add_parser('discard', help='discard a plan').add_argument('id', type=int)
    ne = sub.add_parser('net', help='the edge network').add_subparsers(dest='sub', required=True)
    nc = ne.add_parser('create', help='make it now, with a range or port of your choosing (it is made at the first enrolment otherwise)')
    nc.add_argument('--range', help='a private IPv4 network, /16 to /28 (default: the first of StorageForge\'s that meets nothing in --avoid)')
    nc.add_argument('--port', type=int, help='its UDP port (default: one picked in 52000-59999)')
    nc.add_argument('--avoid', action='append', help='a range or port in use where it runs, such as the storage network\'s; repeat it')
    ne.add_parser('show', help='its members and their pairs').add_argument('--json', action='store_true')
    ne.add_parser('publish', help='a new bundle for every node whose part of it changed')
    ne.add_parser('ranges', help='for a deploy: the edge network\'s and the remote devices\' ranges, comma-separated')
    nep = ne.add_parser('endpoint', help='the public address (and port) sites call an exit at')
    nep.add_argument('exit')
    nep.add_argument('endpoint', help='an IP address, or address:port ([v6]:port)')
    nep.add_argument('--controller', help='where this controller calls the exit, when not there (an exit on its own host or behind the '
                     'same NAT: its private address[:port]); - goes back to the public one')
    ne.add_parser('renew-psk', help='new preshared keys for every pair, or every pair of one node').add_argument('--node')
    si = sub.add_parser('site', help='sites, their targets, and the exit each resource is served from').add_subparsers(dest='sub', required=True)
    sa = si.add_parser('add', help='a site, and a one-time token for its connector, shown once')
    sa.add_argument('name')
    sa.add_argument('--host', help='the host it runs on (for the page)')
    sa.add_argument('--allow', action='append', help='a target it allows: ADDRESS:PORT, or ADDRESS:PORT/udp (again for more)')
    si.add_parser('list', help='the sites, their targets and allow lists').add_argument('--json', action='store_true')
    sl = si.add_parser('allow', help='set what a site allows (a target in use stays)')
    sl.add_argument('name')
    sl.add_argument('targets', nargs='*')
    si.add_parser('retire', help='retire a site: its targets, its connector and its place on the edge network').add_argument('name')
    st = si.add_parser('target', help='a resource\'s target on a site')
    st.add_argument('op', choices=('add', 'remove'))
    st.add_argument('resource')
    st.add_argument('site')
    st.add_argument('address')
    st.add_argument('port', type=int)
    se = si.add_parser('exit', help='the exits a resource is served from, whole (none: no exit)')
    se.add_argument('resource')
    se.add_argument('exits', nargs='*', help='its active exits, in order')
    se.add_argument('--standby', action='append', help='a standby exit: in DNS only when no active one is healthy (again for more)')
    se.add_argument('--drain', action='append', help='an exit kept configured but out of DNS (again for more)')
    ex = sub.add_parser('exits', help='every exit\'s health and roles; drain, undrain, check')
    ex.add_argument('--json', action='store_true')
    exs = ex.add_subparsers(dest='sub')
    exs.add_parser('drain', help='take an exit out of DNS for everything it serves (a plan)').add_argument('exit')
    exs.add_parser('undrain', help='give a drained exit its roles back (a plan)').add_argument('exit')
    exs.add_parser('check', help='observe health and follow the records now')
    aud = sub.add_parser('audit', help='the audit log').add_subparsers(dest='sub', required=True)
    aud.add_parser('verify', help='check its hash chain')

    tl = sub.add_parser('tls', help='the certificate of the page and the API').add_subparsers(dest='sub', required=True)
    tl.add_parser('show', help='its fingerprint, key, names and end date').add_argument('--json', action='store_true')
    tu = tl.add_parser('use', help='use your own certificate and key (PEM)')
    tu.add_argument('--cert', required=True)
    tu.add_argument('--key', required=True)
    tl.add_parser('renew', help='a new self-signed certificate').add_argument('--tls-name', action='append', default=[])
    tc = tl.add_parser('check', help='what the running server negotiates (asks openssl), kept for the crypto inventory')
    tc.add_argument('--address', help='host:port (default $STORAGEFORGE_EDGE_CHECK_ADDRESS, the proxy behind one, else --listen)')
    tc.add_argument('--listen', default=DEFAULT_LISTEN)
    sub.add_parser('crypto', help='the crypto inventory').add_argument('--json', action='store_true')

    bk = sub.add_parser('backup', help='an age-encrypted backup of the database, the keys and the certificate')
    bk.add_argument('--out', required=True, help='the file to write (never overwritten)')
    bk.add_argument('--passphrase-file', help='read the passphrase from the first line of this file (else it is asked for)')
    bk.add_argument('--recipient', action='append', help='an age recipient: age1pq1… (age-keygen -pq), through the age program')
    bk.add_argument('--allow-classical-recipient', action='store_true',
                    help='take a classical recipient (age1… X25519, ssh) too, recorded as an exception')
    rs = sub.add_parser('restore', help='restore a backup into the data folder (stop the controller first)')
    rs.add_argument('file')
    rs.add_argument('--passphrase-file')
    rs.add_argument('--identity', help='an age identity file, for a backup made for recipients')
    rs.add_argument('--force', help='replace a controller with another (a backup of another fingerprint)', action='store_true')

    srv = sub.add_parser('serve', help='run the page and the API, over TLS')
    srv.add_argument('--listen', default=DEFAULT_LISTEN, help=f'address:port (default {DEFAULT_LISTEN}: loopback only)')
    srv.add_argument('--internal', action='store_true', default=os.environ.get('STORAGEFORGE_EDGE_INTERNAL') == '1',
                     help='serve the internal certificate, which only the reverse proxy trusts (default $STORAGEFORGE_EDGE_INTERNAL=1)')
    srv.add_argument('--check-address', help='host:port whose TLS is checked for the inventory (default $STORAGEFORGE_EDGE_CHECK_ADDRESS, '
                     'else --listen): the proxy\'s, behind one')
    srv.add_argument('--nodes-listen', default=os.environ.get('STORAGEFORGE_EDGE_NODES_LISTEN') or '',
                     help='address:port of the nodes\' own listener (their routes only, with the certificate they pin), which the '
                     'controller\'s link forwards to from its edge network address (default $STORAGEFORGE_EDGE_NODES_LISTEN, else none)')
    srv.add_argument('--check-after', type=float, default=2.0, help=argparse.SUPPRESS)
    srv.add_argument('--no-upkeep', action='store_true', help=argparse.SUPPRESS)
    sub.add_parser('monitor', help='each resource\'s last 24 hours and each node\'s health').add_argument('--json', action='store_true')
    al = sub.add_parser('alerts', help='the alerts and where they are sent').add_subparsers(dest='sub', required=True)
    al.add_parser('list', help='open and recently cleared alerts').add_argument('--json', action='store_true')
    al.add_parser('check', help='prune and work the alerts out now, sending what is new (serve does this every minute)')
    al.add_parser('test', help='send a test alert to the webhook and the email that are set')
    asec = al.add_parser('secret', help='set the SMTP password or the webhook\'s bearer token (read from stdin, or asked for)')
    asec.add_argument('name', choices=monitor.SECRETS)
    hc = sub.add_parser('healthcheck', help='whether serve answers here, with this data folder\'s certificate and key')
    hc.add_argument('--listen', default=DEFAULT_LISTEN)
    hc.add_argument('--internal', action='store_true', default=os.environ.get('STORAGEFORGE_EDGE_INTERNAL') == '1')
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == 'init':
            return _init(args)
        if args.cmd == 'restore':
            return _restore(args)
        ctl = Controller(args.data)
        return {'admin': _admin, 'link': _link, 'node-token': _node_token, 'ident': _ident, 'kit': _kit, 'authelia': _authelia, 'brand': _brand, 'token': _token, 'nodes': _nodes, 'updates': _updates, 'bundle': _bundle, 'audit': _audit,
                'plan': _plan_cmd, 'worker': _worker, 'dns-client': _dns_client, 'site-dns': _site_dns, 'net': _net, 'site': _site, 'exits': _exits, 'monitor': _monitor, 'alerts': _alerts, 'login': _login,
                'tls': _tls, 'crypto': _crypto, 'backup': _backup, 'serve': _serve, 'healthcheck': _healthcheck}[args.cmd](args, ctl)
    except (FileNotFoundError, admin.AdminError, tokens.TokenError, bundles.BundleError, keys.EdgeSignError, authelia.AutheliaError, brand.BrandError, tls.TlsError,
            backup.BackupError, plans.PlanError, monitor.MonitorError, ValueError) as exc:
        print(f'storageforge-edge: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
