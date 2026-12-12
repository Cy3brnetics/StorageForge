"""storageforge-edge: the edge controller's command.

    storageforge-edge init                                    the data folder, its keys and database (once; a rerun changes nothing)
    storageforge-edge token new --kind exit|site --name N     a one-time enrolment token, shown once, good for 24 hours
    storageforge-edge nodes list                              the enrolled nodes and how their last bundle went
    storageforge-edge bundle new --node N --file DEST=SRC[:MODE] [--check CMD] [--reload CMD]   the next signed bundle for a node
    storageforge-edge audit verify                            checks the audit log's hash chain
    storageforge-edge serve [--listen 127.0.0.1:8470]         the API

The data folder is --data, else $STORAGEFORGE_EDGE_DATA, else /var/lib/storageforge-edge.
"""
from __future__ import annotations

import argparse
import getpass
import json
import shlex
import sys
import time

from . import bundles, controller, keys, tokens
from .controller import Controller

DEFAULT_LISTEN = '127.0.0.1:8470'


def _actor() -> str:
    try:
        return 'cli:' + getpass.getuser()
    except (KeyError, OSError):
        return 'cli'


def _init(args) -> int:
    ctl, made = Controller.init(args.data, _actor())
    print(f'{"made" if made else "kept"} {ctl.path}; signing key {ctl.fingerprint} (Ed25519 + ML-DSA-87)')
    return 0


def _token(args, ctl: Controller) -> int:
    with ctl.connect() as conn:
        text = ctl.new_token(conn, args.name, args.kind, _actor(), replace=args.replace)
    print(f'One-time token for {args.kind} {args.name}, good for {tokens.HOURS} hours. It is shown only now:', file=sys.stderr)
    print(text)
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


def _serve(args, ctl: Controller) -> int:
    import waitress
    from .app import create_app
    host, _, port = args.listen.rpartition(':')
    print(f'storageforge-edge on http://{args.listen}, key {ctl.fingerprint[:16]}…', file=sys.stderr)
    waitress.serve(create_app(ctl), host=host.strip('[]'), port=int(port), threads=8)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog='storageforge-edge', description='SF Edge (alias SFProxy): the edge controller.')
    p.add_argument('--data', help=f'the data folder (default $STORAGEFORGE_EDGE_DATA or {controller.DEFAULT_DATA})')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('init', help='make the data folder, its keys and database')
    tok = sub.add_parser('token', help='enrolment tokens').add_subparsers(dest='sub', required=True)
    new = tok.add_parser('new', help='a one-time token for a node, shown once')
    new.add_argument('--kind', required=True, choices=tokens.KINDS)
    new.add_argument('--name', required=True)
    new.add_argument('--replace', action='store_true', help='re-enrol a node that is enrolled already (its keys are pinned anew)')
    nodes = sub.add_parser('nodes', help='enrolled nodes').add_subparsers(dest='sub', required=True)
    nodes.add_parser('list', help='list them').add_argument('--json', action='store_true')
    bun = sub.add_parser('bundle', help='config bundles').add_subparsers(dest='sub', required=True)
    bnew = bun.add_parser('new', help='the next signed bundle for a node')
    bnew.add_argument('--node', required=True)
    bnew.add_argument('--file', action='append', default=[], help='DEST=SRC[:MODE]: DEST relative to the node\'s root, MODE octal')
    bnew.add_argument('--check', help='the command that checks the new files before they are swapped in ({staging} is their folder)')
    bnew.add_argument('--reload', help='the command run once they are in')
    aud = sub.add_parser('audit', help='the audit log').add_subparsers(dest='sub', required=True)
    aud.add_parser('verify', help='check its hash chain')
    srv = sub.add_parser('serve', help='run the API')
    srv.add_argument('--listen', default=DEFAULT_LISTEN, help=f'address:port (default {DEFAULT_LISTEN}: loopback only)')
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == 'init':
            return _init(args)
        ctl = Controller(args.data)
        return {'token': _token, 'nodes': _nodes, 'bundle': _bundle, 'audit': _audit, 'serve': _serve}[args.cmd](args, ctl)
    except (FileNotFoundError, tokens.TokenError, bundles.BundleError, keys.EdgeSignError, ValueError) as exc:
        print(f'storageforge-edge: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
