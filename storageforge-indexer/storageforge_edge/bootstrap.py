"""Enrolment over the edge network: a node's token, made so that the node never needs the controller's URL (tokens.py, sfe2).

The controller is a member of the edge network (its link, a node of kind controller, run beside it: link.py). Once its link has
enrolled, every token made here for an exit or a site is an sfe2 token: the node is put on the network at once with a WireGuard key
derived from the token (edgenet.pre_join), and its one bootstrap pair gets a preshared key derived from the token as well, sealed to
the pair's other end (edgenet.boot_psk). The token carries the rest (join information): the node's address, the controller's
address, API port and WireGuard key, and for a site the exit it joins through.

    an exit     the controller dials it at the endpoint given here (its public address, or ctl_endpoint, its address as the
                controller's host reaches it), so the exit only has to accept that one peer; it then enrols over the tunnel
    a site      dials the exit given here (via; the only exit, or the first by name, when none is given), which forwards its
                enrolment and, after it, its pulls to the controller. The exit has to be enrolled already

The same token works for a main controller's plan (edge-enrol, the vault, the host's secret file) and for the standalone kit (its
compose files): both only carry the token to the node. Before the link has enrolled (a controller with no link, as before), a token is
the sfe1 kind, and the node enrols at the controller's URL.
"""
from __future__ import annotations

from . import edgenet, store, tokens


class BootstrapError(tokens.TokenError):
    """A token that cannot be made to enrol over the edge network. The text says why, for a person."""


def ready(conn) -> dict | None:
    """The edge network when its controller is on it (its link has enrolled), else None."""
    network = edgenet.load(conn)
    return network if edgenet.controller_of(network) else None


def exits_enrolled(network: dict) -> list[str]:
    return sorted(m['host'] for m in network['members'] if m.get('kind') == 'exit' and m['state'] == 'active' and m.get('public_key')
                  and not m.get('boot'))


def pick_via(network: dict, via: str | None) -> str:
    exits = exits_enrolled(network)
    if via:
        if via not in exits:
            raise BootstrapError(f'{via} is not an enrolled exit: a site joins through an exit that has joined already')
        return via
    if not exits:
        raise BootstrapError('a site joins through an exit, and none has joined yet: set up an exit first, then the site')
    return exits[0]


def make_token(ctl, conn, name: str, kind: str, actor: str, now: int, *, replace: bool = False, endpoint: str | None = None,
               ctl_endpoint: str | None = None, via: str | None = None) -> str:
    """A one-time token for name, inside the caller's transaction: sfe2 when the controller is on the edge network, else sfe1. The
    caller publishes after its transaction, so the controller's link (or the site's exit) gets the bootstrap peer."""
    text = tokens.make(conn, name, kind, ctl.fingerprint, actor, now, replace=replace)
    network = ready(conn) if kind in ('exit', 'site') else None
    if network is None:
        if kind == 'exit' and endpoint:           # kept for later: sites call it there once it has enrolled
            net = edgenet.load(conn)
            m = edgenet.member(net, name) if net else None
            if m and m['state'] == 'active' and m.get('kind') == 'exit':
                edgenet.set_endpoint(net, name, endpoint)
                edgenet.save(conn, net)
        return text
    secret, _ = tokens.parse(text)
    _private, public, psk = tokens.boot_keys(secret)
    ctl_m = edgenet.controller_of(network)
    try:
        if kind == 'exit':
            if not endpoint:
                raise BootstrapError('the controller calls a new exit at its public address (and port, when not the network\'s): give it')
            m = edgenet.pre_join(network, name, kind, public, endpoint, ctl_endpoint)
            other = ctl_m['host']
            peer = None
        else:
            via = pick_via(network, via)
            x = edgenet.member(network, via)
            ep = edgenet.sfnet.format_endpoint(x.get('endpoint'), x.get('endpoint_port') or network['port']) if x.get('endpoint') else None
            if not ep:
                raise BootstrapError(f'exit {via} has no public address yet: give it one (Network, Endpoint) before a site joins through it')
            m = edgenet.pre_join(network, name, kind, public, via=via)
            other = via
            peer = {'n': via, 'k': x['public_key'], 'e': ep, 'a': x['address']}
        edgenet.boot_psk(conn, network, name, other, psk, now)
    except edgenet.NetError as exc:
        raise BootstrapError(str(exc)) from None
    edgenet.save(conn, network)
    info = {'n': name, 'k': kind, 'a': f'{m["address"]}/{edgenet.prefix_of(network)}', 'i': edgenet.iface_of(network),
            'l': int(network['port']), 'c': {'k': ctl_m['public_key'], 'a': ctl_m['address'], 'p': edgenet.api_port(network)}}
    if peer:
        info['x'] = peer
    ctl.audit(conn, actor, 'net-bootstrap', 'ok', name, {'kind': kind, 'address': m['address'], 'through': other,
                                                         'endpoint': endpoint if kind == 'exit' else None})
    return tokens.with_join(text, info)


def prune(ctl, conn, now: int) -> list[str]:
    """Inside the caller's transaction: bootstrap members whose tokens are used up or out of date are taken off the network."""
    network = edgenet.load(conn)
    if not network:
        return []
    gone = edgenet.prune_boot(conn, network, now)
    if gone:
        edgenet.save(conn, network)
        for name in gone:
            ctl.audit(conn, 'system', 'net-bootstrap-gone', 'ok', name, {'why': 'its token was used up or ran out before it enrolled'})
    return gone


def link_token(ctl, path, now: int) -> str:
    """The controller's own link's token, in the file path (on a volume only the link and the controller mount), while the link has
    not enrolled: 'enrolled' (and the file removed), 'kept' (a token there is still good) or 'made'. The file is 0640, group 10003,
    which the link reads with that group added and no other right."""
    import os
    from pathlib import Path
    path = Path(path)
    with ctl.connect() as conn:
        if conn.execute('SELECT 1 FROM edge_nodes WHERE name = ?', (tokens.CONTROLLER,)).fetchone():
            path.unlink(missing_ok=True)
            return 'enrolled'
        try:
            secret, _ = tokens.parse(path.read_text())
            row = conn.execute('SELECT 1 FROM edge_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?',
                               (tokens.hash_secret(secret), now + 3600)).fetchone()
            if row:
                return 'kept'
        except (OSError, tokens.TokenError):
            pass
        with store.tx(conn):
            text = tokens.make(conn, tokens.CONTROLLER, 'controller', ctl.fingerprint, 'system', now)
            ctl.audit(conn, 'system', 'token-new', 'ok', tokens.CONTROLLER, {'kind': 'controller', 'for': 'its own link',
                                                                            'expires_at': now + tokens.HOURS * 3600})
    tmp = path.with_name(f'.{path.name}.new')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, 'w') as out:
        out.write(text + '\n')
        os.fchmod(out.fileno(), 0o640)
    os.replace(tmp, path)
    return 'made'
