"""Publishing: the next bundle for each node whose part of the edge network, or whose site files, changed.

A node's bundle (bundles.py) is its whole set of files. Publishing manages some of them and keeps the rest as the node's last
bundle had them (a file put there with `storageforge-edge bundle new`, say):

    sfedge/net.json   every member that has a peer, or had the file before: its interface, address, port and peers, each peer's
                      preshared key sealed to it (edgenet.py)
    targets.conf      every site: its exits and the targets it forwards to, from which its connector makes its firewall and its
                      nginx (edgesites.py); a site's bundle is checked and reloaded by the connector (edgesites.CHECK, RELOAD)
    site/...          a site with its LAN's DNS on (sitedns.py): dns.json (0600), internal.json, and cert.pem once an exit had its
                      request signed
    exit/...          every exit: the nginx, ModSecurity and firewall configuration compiled from the resources it serves (each
                      exit a resource lists, in any role: resourceexits.py) or passes on over the mesh to the exit that serves
                      them (edgeexits.relayed_on), their access rules and the rule lists (edgeexits.py, compile_nginx.py); checked and reloaded
                      by the exit (edgeexits.CHECK, RELOAD). Once the controller is on the network every exit has them, even serving
                      nothing: its firewall opens the edge network's port to the controller from them
    sfedge/controller.json
                      every node, once the controller is on the network: its address there and its API port, which the node calls
                      from then on instead of the controller's URL (edgenet.controller_text)
    sfedge/paths.json every end of a pair with relays staged by the ring-policy plan (edgepath.py): the pair's relays, primary
                      first, which its caller steers through; signed on its own with the controller's hybrid key, with a seq and
                      an expiry, so the node's probe takes nothing it did not make
    exit/relay-udp.json, site/relay-udp.json
                      a relay's forwards, signed the same way: per allocation a port in 41000-41999 and the callee's own endpoint
    link              the controller's own link (kind controller): its net.json and controller.json, checked and reloaded by the
                      link (link.CHECK, RELOAD), and sfedge/link.json: the exits that pass the controller's page on from remote
                      devices (edgedevices.ADMIN), which the link lets in to the page's port and nothing else

A node whose files would be the same as in its last bundle gets none. A pair's preshared key is made here when it has none (sealed
to both ends at once), and each one made is in the audit log by its pair and generation, never the key. Publishing runs after every
plan that changes the network or a site, after a node enrols, and when `serve` starts (at_start, tried again every minute until it
has run once); `storageforge-edge net publish` runs it by hand.
"""
from __future__ import annotations

import json
import time

from . import access, authelia, edgedevices, edgeexits, edgelogin, edgenet, edgepath, edgesites, link, sitedns, store


def _last(conn, node: str) -> dict | None:
    row = conn.execute('SELECT manifest FROM edge_bundles WHERE node = ? ORDER BY serial DESC LIMIT 1', (node,)).fetchone()
    return json.loads(row[0]) if row else None


def staff(ctl, conn) -> set[str]:
    """The controller's own sign-in names with an admin, operator or viewer role: whose remote devices reach its page."""
    where = getattr(ctl, 'authelia_dir', None)
    if where is None:
        return set()
    try:
        users = authelia.list_users(where)
    except (authelia.AutheliaError, OSError, ValueError):
        return set()
    m = access.mapping(conn)
    return {u['username'] for u in users if not u['disabled'] and access.role_of(u['groups'] or [], m)}


def dns_exits(conn, network: dict | None) -> list[str]:
    """The edge network addresses of the exits that are nameservers of a domain (edgedns.py): they transfer zones from the hidden
    primary beside the link."""
    from . import edgedns
    if not network:
        return []
    names = {x for d in edgedns.domains(conn) if d['hosting'] == 'exits' for x in d['exits']}
    return sorted({m['address'] for m in network['members'] if m.get('kind') == 'exit' and m['state'] == 'active' and m['host'] in names})


def page_exits(conn, network: dict | None) -> list[str]:
    """The edge network addresses of the exits that pass the controller's page on from remote devices."""
    if not network:
        return []
    return sorted({m['address'] for m in network['members'] if m.get('kind') == 'exit' and m['state'] == 'active' and not m.get('boot')
                   and edgedevices.on_exit(conn, m['host']) and edgedevices.admin_served(conn, m['host'])})


def desired(ctl, conn, now: int | None = None) -> dict:
    """{node: {'files': [(path, mode, content)], 'check', 'reload'}} for each node whose bundle should change. Inside the caller's
    transaction: the pairs' preshared keys are made (and audited) here."""
    network = edgenet.load(conn)
    if network and edgenet.prune_boot(conn, network, int(now if now is not None else time.time())):
        edgenet.save(conn, network)
    lk = edgenet.links(conn) if network else set()
    ctl_text = edgenet.controller_text(network)
    if network:
        made, _missing = edgenet.ensure_psk(conn, network, lk, now)
        for m in made:
            ctl.audit(conn, 'system', 'net-psk', 'ok', ' and '.join(m['pair']), {'gen': m['gen'], 'sealed_to': m['pair']})
    psks = edgenet.psk_state(conn)['pairs']
    people = staff(ctl, conn)
    now = int(now if now is not None else time.time())
    ring_made = edgepath.bodies(conn, network, now) if network else {'nodes': {}, 'policy': {}}
    cache = edgepath.signing_cache(conn)
    out = {}
    for name, kind in conn.execute('SELECT name, kind FROM edge_nodes ORDER BY name').fetchall():
        last = _last(conn, name)
        files = {f['path']: (f['mode'], f['content']) for f in (last or {}).get('files', [])}
        had_paths = set(files)
        check, reload = (last or {}).get('check'), (last or {}).get('reload')
        cfg = edgenet.node_config(network, lk, psks, name) if network else None
        if cfg is not None and (cfg['peers'] or edgenet.NET_FILE in files or kind == 'controller'):
            files[edgenet.NET_FILE] = (0o600, edgenet.config_text(cfg))
        if ctl_text is not None and cfg is not None:
            files[edgenet.CTL_FILE] = (0o644, ctl_text)
        if kind == 'controller':
            check, reload = list(link.CHECK), list(link.RELOAD)
            if cfg is not None:
                files[link.LINK_FILE] = (0o644, link.link_text(page_exits(conn, network), dns_exits(conn, network)))
        if kind == 'site':
            conf = edgesites.site_files(conn, network, lk, name)
            if conf is not None or edgesites.TARGETS_FILE in files:
                # a site the network has no place for (retired, not a member) keeps a targets.conf that forwards nothing
                files[edgesites.TARGETS_FILE] = (0o644, conf if conf is not None else edgesites.off_text(name))
                check, reload = list(edgesites.CHECK), list(edgesites.RELOAD)
            # the site's DNS for its LAN (sitedns.py): site/dns.json (0600), site/internal.json and its certificate once signed
            part = sitedns.site_part(conn, network, name, now) if conf is not None else None
            for p in [p for p in files if p.startswith(sitedns.DIR + '/')]:
                del files[p]
            files.update(part or {})
        if kind == 'exit':
            had = any(p.startswith('exit/') for p in files)
            # an exit that serves nothing and never did gets no exit files: it runs its own empty set until it has a resource
            exit_files = edgeexits.bundle_files(conn, network, lk, name, now, edgelogin.users_text(ctl), people) \
                if had or ctl_text or edgeexits.resources_on(conn, name) or edgedevices.on_exit(conn, name) else None
            if exit_files is not None or had:
                # an exit the network has no place for keeps serving nothing: the empty set, which only closes connections
                for p in [p for p in files if p.startswith('exit/')]:
                    del files[p]
                for p, mode, content in exit_files or [(f'exit/{k}', 0o644, v) for k, v in edgeexits.empty_files().items()]:
                    files[p] = (mode, content)
                check, reload = list(edgeexits.CHECK), list(edgeexits.RELOAD)
        # the relay paths (edgepath.py), each file signed on its own: an exit's forwards only beside its exit files, a site's
        # beside its targets.conf, the paths for any end of a pair with relays staged
        signed = edgepath.files_for(ctl, conn, ring_made, name, kind, had_paths, now, cache) if network else {}
        for p, v in signed.items():
            if p == edgepath.PATHS_FILE or (kind == 'exit' and any(q.startswith('exit/') and q != p for q in files)) \
                    or (kind == 'site' and edgesites.TARGETS_FILE in files):
                files[p] = v
        if not files:
            continue
        want = sorted((p, m, c) for p, (m, c) in files.items())
        if last is not None and want == sorted((f['path'], f['mode'], f['content']) for f in last['files']) \
                and check == last['check'] and reload == last['reload']:
            continue
        out[name] = {'files': want, 'check': check, 'reload': reload}
    edgepath.save_cache(conn, cache)
    return out


def publish(ctl, conn, actor: str, now: int | None = None) -> dict:
    """Makes the bundles desired() says. Returns {'made': {node: serial}}."""
    now = int(now if now is not None else time.time())
    with store.tx(conn):
        wants = desired(ctl, conn, now)
    made = {}
    for node, want in wants.items():
        signed = ctl.make_bundle(conn, node, want['files'], want['check'], want['reload'], actor, now)
        made[node] = signed['manifest']['serial']
    return {'made': made}


def at_start(ctl, conn, now: int | None = None, again: bool = False) -> dict:
    """What `serve` runs before it answers: every node's files compiled again by this controller's code, and a bundle for each node
    whose files differ from its last one. An upgrade that changes what the compilers write (a fix, with or without a new version
    number) reaches the nodes with no plan to set it off; a restart that changes nothing makes nothing. A failure is audited, not
    raised (Controller.publish, quiet); what was made is audited once, with the version that made it. again: a later try after one
    that failed (serve's upkeep, every minute): its failure is raised, so the audit log has the first one and not a line a minute."""
    from storageforge_index import __version__
    done = ctl.publish(conn, 'system', quiet=not again, now=now)
    if done['made']:
        with store.tx(conn):
            ctl.audit(conn, 'system', 'net-publish', 'ok', None, {'at': 'start', 'version': __version__, 'nodes': sorted(done['made'])})
    return done
