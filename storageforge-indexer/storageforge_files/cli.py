"""storageforge-files: SF Files' command line (docs/files.md).

    storageforge-files init [--domain NAME] [--port 8480] [--tls-name NAME ...]   the data folder, database, audit key, SSH CA key,
                                     certificates and (with a domain) the sign-in service's configuration; a rerun keeps every key
    storageforge-files serve [--listen 0.0.0.0:8480] [--internal]   the page and its API, over TLS
    storageforge-files healthcheck [--listen ...] [--internal]      whether serve answers, its certificate pinned
    storageforge-files host add NAME --address A --host-key 'ssh-ed25519 AAAA...' [--port 22] [--user sf-files] [--kex-mode strict]
                                     [--via ADDRESS]      a host SF Files may reach, its key pinned
    storageforge-files host list | host remove NAME
    storageforge-files inventory import FILE     {"hosts": [...]} (unsigned in phase 1: the controller's wizard signs it later)
    storageforge-files host-script [--root PATH ...] [--remove]   the files-access setup for one host, as a script to read and run there
    storageforge-files rule add --action allow --who group:media --hosts 'nas' --paths /srv/media --ops read [--at N]
    storageforge-files rule list | rule remove N
    storageforge-files index set --url https://controller:8443 --token-file FILE (--pin SHA256 | --cafile FILE)
    storageforge-files index show | index test
    storageforge-files ca show                   the SSH CA's public key and the authorized_keys line a host gets
    storageforge-files scan-saves binary|all     which saves from the page are virus-scanned: non-text ones (the default), or all
    storageforge-files audit verify | audit tail
    storageforge-files authelia user add NAME --role viewer|editor|admin | user passwd NAME | user remove NAME | user list
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import http.client
import json
import os
import shlex
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

from storageforge_common import keyfiles, tls

from . import authn, rules as rules_mod, sshcert, store, transport

DEFAULT_PORT = 8480
INTERNAL_NAMES = ('files', 'authelia', 'localhost', '127.0.0.1')


def _actor() -> str:
    return f'cli:{os.environ.get("SUDO_USER") or os.environ.get("USER") or "root"}'


def _data(args) -> store.Data:
    return store.Data(args.data)


def _tls_dir(data: store.Data) -> Path:
    return Path(os.environ.get('STORAGEFORGE_FILES_TLS_DIR') or data.folder / 'tls')


def _authelia_dir(data: store.Data) -> Path:
    return authn.folder(data.folder)


def _split(listen: str) -> tuple[str, int]:
    host, _, port = listen.rpartition(':')
    return host.strip('[]') or '127.0.0.1', int(port)


class _Conn:
    def __init__(self, data: store.Data):
        self.data = data

    def __enter__(self):
        self.c = self.data.connect()
        return self.c

    def __exit__(self, *exc):
        self.c.close()


# ── init ────────────────────────────────────────────────────────────
def _init(args) -> int:
    data = _data(args)
    made = data.init()
    include_dir = os.environ.get('STORAGEFORGE_FILES_PROXY_INCLUDE_DIR')
    if include_dir:
        if not os.environ.get(authn.SECRET_ENV):
            raise authn.AccessError(f'set {authn.SECRET_ENV} for the proxy include')
        authn.init_proxy(Path(os.environ[authn.SECRET_ENV]), Path(include_dir))
    if not data.ca_key_path.exists():
        sshcert.CA.generate(data.ca_key_path)
        made.append('ssh-ca.key')
    ca = sshcert.CA.load(data.ca_key_path)
    tdir = _tls_dir(data)
    domain = args.domain or os.environ.get('STORAGEFORGE_FILES_DOMAIN') or None
    names = [*args.tls_name, *([domain] if domain else [])]
    if not (tdir / tls.CERT).exists() or not (tdir / tls.KEY).exists():
        tls.make_self_signed(tdir, tls.names_here(names, env='STORAGEFORGE_FILES_TLS_NAMES'))
        made.append('tls.crt')
    if not (tdir / tls.INTERNAL_CERT).exists():
        tls.make_self_signed(tdir, list(INTERNAL_NAMES), cert_name=tls.INTERNAL_CERT, key_name=tls.INTERNAL_KEY)
        made.append('internal.crt')
    with _Conn(data) as c:
        store.set_setting(c, 'ca_public', ca.public_line)
        if domain:
            port = args.port or int(os.environ.get('STORAGEFORGE_FILES_PORT') or DEFAULT_PORT)
            store.set_setting(c, 'domain', domain)
            mapping = authn.mapping(c)
            got = authn.write_config(_authelia_dir(data), domain, port, mapping, store.get_setting(c, 'brand_name') or '')
            made += [f'authelia/{m}' for m in got['made']]
        if made:
            store.audit(c, data.audit_key(), _actor(), 'init', 'ok', None, {'made': made, 'ca': ca.fingerprint})
    cert = tls.info(tdir)
    print(f'data       {data.folder}')
    print(f'TLS        SHA-256 {cert["sha256_colons"]}')
    print(f'SSH CA     {ca.fingerprint}')
    print('next       storageforge-files host add …, rule add …, index set …' if not made else f'made       {", ".join(made)}')
    return 0


# ── serving ─────────────────────────────────────────────────────────
def build(data: store.Data, index=None, transport_=None):
    from .library import Library
    from .web import create_app, index_from_settings
    if transport_ is None:
        conn_holder = data

        def lookup(name):
            with _Conn(conn_holder) as c:
                return store.host(c, name)
        transport_ = transport.SshTransport(lookup, sshcert.CA.load(data.ca_key_path))
    index = index if index is not None else index_from_settings(data)
    from .scanner import Clamd
    from .staging import Staging
    staging = Staging(os.environ.get('STORAGEFORGE_FILES_STAGING') or data.folder / 'staging')
    def audited(item):
        with _Conn(data) as c:
            store.audit(c, data.audit_key(), 'storageforge-files', f'{item["kind"]}.expire', 'ok', item['id'],
                        {k: v for k, v in item.items() if k != 'kind' and v is not None})
    staging.sweep(on_remove=audited)

    def sweep_hourly():
        while True:
            time.sleep(3600)
            try:
                staging.sweep(on_remove=audited)
            except OSError:
                pass
    threading.Thread(target=sweep_hourly, daemon=True, name='staging-sweep').start()
    scanner = Clamd(os.environ.get('STORAGEFORGE_FILES_CLAMD') or '/run/clamd/clamd.sock')
    return create_app(data, Library(data.connect, index, transport_), staging=staging, scanner=scanner)


def _serve(args) -> int:
    data = _data(args)
    app = build(data)
    host, port = _split(args.listen)
    server = tls.make_server(host, port, _tls_dir(data), app, internal=args.internal)
    print(f'storageforge-files on https://{args.listen}{" (behind the proxy)" if args.internal else ""}', file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _healthcheck(args) -> int:
    data = _data(args)
    want = tls.fingerprint_of(tls.load_cert(_tls_dir(data) / (tls.INTERNAL_CERT if args.internal else tls.CERT)))
    host, port = _split(args.listen)
    host = '127.0.0.1' if host in ('0.0.0.0', '::') else host
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    conn = http.client.HTTPSConnection(host, port, timeout=4, context=ctx)
    try:
        conn.connect()
        if hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != want:
            print("unhealthy: the server answers with another certificate than the data folder's", file=sys.stderr)
            return 1
        conn.request('GET', '/brand.json')
        ok = conn.getresponse().status == 200
    except (OSError, socket.timeout) as exc:
        print(f'unhealthy: {exc}', file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0 if ok else 1


# ── hosts ───────────────────────────────────────────────────────────
def _host(args) -> int:
    data = _data(args)
    with _Conn(data) as c:
        if args.sub == 'add':
            h = store.put_host(c, {'name': args.name, 'address': args.address, 'port': args.port, 'user': args.user,
                                   'host_keys': args.host_key, 'kex_mode': args.kex_mode, 'via': args.via}, _actor())
            store.audit(c, data.audit_key(), _actor(), 'host.put', 'ok', h['name'], {k: v for k, v in h.items() if k != 'host_keys'}
                        | {'host_keys': len(h['host_keys'])})
            print(f'{h["name"]}: {h["user"]}@{h["address"]}:{h["port"]}, {len(h["host_keys"])} host key(s) pinned, key exchange {h["kex_mode"]}')
            return 0
        if args.sub == 'remove':
            if not store.remove_host(c, args.name):
                print(f'no host {args.name}', file=sys.stderr)
                return 1
            store.audit(c, data.audit_key(), _actor(), 'host.remove', 'ok', args.name)
            return 0
        rows = store.hosts(c)
    if args.json:
        print(json.dumps(rows, indent=1))
    for h in rows:
        print(f'{h["name"]:<20} {h["user"]}@{h["address"]}:{h["port"]}{" via " + h["via"] if h["via"] else ""}  {h["kex_mode"]}  '
              f'{len(h["host_keys"])} key(s)')
    if not rows:
        print('no hosts yet: storageforge-files host add NAME --address A --host-key "ssh-ed25519 AAAA..."')
    return 0


def _inventory(args) -> int:
    data = _data(args)
    doc = json.loads(Path(args.file).read_text())
    with _Conn(data) as c:
        names = store.import_inventory(c, doc, _actor())
        store.audit(c, data.audit_key(), _actor(), 'inventory.import', 'ok', None, {'hosts': names, 'signed': False})
    print(f'{len(names)} host(s): {", ".join(names)}')
    return 0


def host_script(ca_line: str, roots: list[str], remove: bool = False, principal: str = 'sf-files') -> str:
    """The files-access setup for one host (or its removal): an account, its one authorized_keys line, the helper, one sudoers line,
    the roots. Report-first is the step's (phase 7); this is the hand-run form, and it looks before it acts."""
    for r in roots:
        if not r.startswith('/') or any(ch in r for ch in '\n\r\0') or '/../' in r + '/' or '/./' in r + '/':
            raise ValueError(f'{r!r}: a root is an absolute path')
    helper_b64 = base64.b64encode(transport.helper_text().encode()).decode()
    akl = f'cert-authority,principals="{principal}",restrict,command="{sshcert.FORCE_COMMAND}" {ca_line}'
    if remove:
        return f"""#!/bin/bash
# Removes SF Files' access from this host (files-access, absent). Run as root.
set -euo pipefail
rm -f /etc/sudoers.d/storageforge-files {shlex.quote(sshcert.HELPER)}
rm -rf /etc/storageforge-files
if id {principal} >/dev/null 2>&1; then userdel -r {principal} 2>/dev/null || userdel {principal}; fi
echo 'SF Files access removed'
"""
    roots_text = ''.join(f'printf "%s\\n" {shlex.quote(r)}\n' for r in roots)
    return f"""#!/bin/bash
# SF Files' access to this host (files-access, present): written by storageforge-files host-script. Run as root, after reading it.
# An account with no password that can only run the helper, as root, through one sudoers line; the helper serves only the roots.
set -euo pipefail
umask 022
command -v sudo >/dev/null || {{ echo 'sudo is needed' >&2; exit 1; }}
# hard links to another user's files are what the helper's root checks cannot see by name: the kernel must refuse to make them
[ "$(cat /proc/sys/fs/protected_hardlinks 2>/dev/null)" = 1 ] || {{
  echo 'fs.protected_hardlinks is not 1 here: set it (sysctl -w fs.protected_hardlinks=1, and in /etc/sysctl.d) first' >&2; exit 1; }}
if ! id {principal} >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/storageforge-files --create-home --shell /bin/sh {principal}
  passwd -l {principal} >/dev/null
fi
install -d -m 0755 -o root -g root /usr/local/libexec /etc/storageforge-files
tmp=$(mktemp)
printf '%s' '{helper_b64}' | base64 -d > "$tmp"
install -m 0755 -o root -g root "$tmp" {shlex.quote(sshcert.HELPER)}
rm -f "$tmp"
{{
  :
{roots_text}}} > /etc/storageforge-files/roots.new
install -m 0644 -o root -g root /etc/storageforge-files/roots.new /etc/storageforge-files/roots
rm -f /etc/storageforge-files/roots.new
home=$(getent passwd {principal} | cut -d: -f6)
# the key line belongs to root, so the account it lets in can never change what it lets in
install -d -m 0755 -o root -g root "$home/.ssh"
printf '%s\\n' {shlex.quote(akl)} > "$home/.ssh/authorized_keys"
chown root:root "$home/.ssh/authorized_keys"; chmod 0644 "$home/.ssh/authorized_keys"
# "" : the helper with no arguments and nothing else; its request comes on standard input
printf '%s\\n' {shlex.quote(f'{principal} ALL=(root) NOPASSWD: {sshcert.HELPER} ""')} > /etc/sudoers.d/storageforge-files.new
visudo -cf /etc/sudoers.d/storageforge-files.new >/dev/null
install -m 0440 -o root -g root /etc/sudoers.d/storageforge-files.new /etc/sudoers.d/storageforge-files
rm -f /etc/sudoers.d/storageforge-files.new
echo 'SF Files access set up: roots in /etc/storageforge-files/roots'
"""


def _host_script(args) -> int:
    data = _data(args)
    ca = sshcert.CA.load(data.ca_key_path)
    print(host_script(ca.public_line, args.root or [], args.remove, args.user), end='')
    return 0


# ── rules ───────────────────────────────────────────────────────────
def _split_list(values) -> list[str]:
    return [x.strip() for v in values or [] for x in v.split(',') if x.strip()]


def _rule(args) -> int:
    data = _data(args)
    with _Conn(data) as c:
        current = store.rules(c)
        if args.sub == 'add':
            rule = rules_mod.validate({'action': args.action, 'who': _split_list(args.who), 'hosts': _split_list(args.hosts),
                                       'paths': _split_list(args.paths), 'ops': _split_list(args.ops), **({'note': args.note} if args.note else {})})
            at = len(current) if args.at is None else max(0, min(args.at, len(current)))
            current.insert(at, rule)
            store.set_rules(c, current, _actor())
            store.audit(c, data.audit_key(), _actor(), 'rule.add', 'ok', None, {'at': at, 'rule': rules_mod.text(rule)})
        elif args.sub == 'remove':
            if not 0 <= args.n < len(current):
                print(f'no rule {args.n}', file=sys.stderr)
                return 1
            gone = current.pop(args.n)
            store.set_rules(c, current, _actor())
            store.audit(c, data.audit_key(), _actor(), 'rule.remove', 'ok', None, {'at': args.n, 'rule': rules_mod.text(gone)})
        current = store.rules(c)
    if not current:
        print('no rules: nobody may read anything (deny by default)')
    for i, r in enumerate(current):
        print(f'{i:>3}  {rules_mod.text(r)}')
    return 0


# ── the index client ────────────────────────────────────────────────
def _index(args) -> int:
    data = _data(args)
    with _Conn(data) as c:
        if args.sub == 'set':
            from . import index as index_mod
            token = Path(args.token_file).read_text().strip()
            index_mod.HttpIndex(args.url, token, pin=args.pin, cafile=args.cafile)        # checks what it is given
            keyfiles.write_private(data.index_token_path, token.encode())
            for k, v in (('index_url', args.url), ('index_pin', (args.pin or '').replace(':', '').lower()), ('index_cafile', args.cafile or '')):
                store.set_setting(c, k, v)
            store.audit(c, data.audit_key(), _actor(), 'index.set', 'ok', None, {'url': args.url, 'pinned': bool(args.pin)})
        url = store.get_setting(c, 'index_url')
    if args.sub == 'test':
        from .web import index_from_settings
        idx = index_from_settings(data)
        if idx is None:
            print('no index client: storageforge-files index set', file=sys.stderr)
            return 1
        hosts = idx.hosts()
        print(f'{url}: {len(hosts)} host(s) in this token\'s scope: {", ".join(h["name"] for h in hosts)}')
        return 0
    print(f'index      {url or "not set"}; token {"kept" if data.index_token_path.exists() else "none"}')
    return 0


def _scan_saves(args) -> int:
    data = _data(args)
    with _Conn(data) as c:
        store.set_setting(c, 'scan_saves', args.which)
        store.audit(c, data.audit_key(), _actor(), 'setting.scan_saves', 'ok', None, {'which': args.which})
    print(f'saves scanned: {"every one" if args.which == "all" else "those that are not text"}')
    return 0


def _ca(args) -> int:
    ca = sshcert.CA.load(_data(args).ca_key_path)
    print(ca.public_line)
    print(f'fingerprint  {ca.fingerprint}')
    print(f'host line    {ca.authorized_keys_line()}')
    return 0


def _audit(args) -> int:
    data = _data(args)
    with _Conn(data) as c:
        if args.sub == 'tail':
            for e in reversed(store.audit_tail(c, args.limit)):
                print(json.dumps(e, sort_keys=True))
            return 0
        ok, n, bad = store.verify_audit(c, data.audit_key())
    print(f'{n} entries, {"intact" if ok else f"BROKEN at entry {bad}"}')
    return 0 if ok else 1


def _authelia(args) -> int:
    data = _data(args)
    where = _authelia_dir(data)
    if args.sub == 'list':
        for u in authn.list_users(where):
            print(f'{u["username"]:<20} {", ".join(u["groups"])}{"  (disabled)" if u["disabled"] else ""}')
        return 0
    if args.sub == 'remove':
        authn.remove_user(where, args.name)
    else:
        pw = getpass.getpass(f'Password for {args.name}: ') if sys.stdin.isatty() else sys.stdin.readline().rstrip('\n')
        if len(pw) < authn.MIN_PASSWORD:
            print(f'a password is at least {authn.MIN_PASSWORD} characters', file=sys.stderr)
            return 1
        if args.sub == 'add':
            with _Conn(data) as c:
                groups = authn.mapping(c)
            group = next((g for g in sorted(groups) if groups[g] == args.role), None)
            if group is None:
                raise authn.AccessError(f'no group maps to {args.role}')
            authn.add_user(where, args.name, pw, [group])
        else:
            authn.set_password(where, args.name, pw)
    with _Conn(data) as c:
        store.audit(c, data.audit_key(), _actor(), f'authelia.{args.sub}', 'ok', args.name)
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog='storageforge-files', description='SF Files: one library of every file on every managed host')
    p.add_argument('--data', default=None, help='the data folder (default $STORAGEFORGE_FILES_DATA or /var/lib/storageforge-files)')
    sub = p.add_subparsers(dest='cmd', required=True)
    i = sub.add_parser('init')
    i.add_argument('--domain')
    i.add_argument('--port', type=int)
    i.add_argument('--tls-name', action='append', default=[])
    for name in ('serve', 'healthcheck'):
        s = sub.add_parser(name)
        s.add_argument('--listen', default=os.environ.get('STORAGEFORGE_FILES_LISTEN') or f'127.0.0.1:{DEFAULT_PORT}')
        s.add_argument('--internal', action='store_true', default=os.environ.get('STORAGEFORGE_FILES_INTERNAL') == '1')
    h = sub.add_parser('host')
    hs = h.add_subparsers(dest='sub', required=True)
    ha = hs.add_parser('add')
    ha.add_argument('name')
    ha.add_argument('--address', required=True)
    ha.add_argument('--port', type=int, default=22)
    ha.add_argument('--user', default='sf-files')
    ha.add_argument('--host-key', action='append', required=True)
    ha.add_argument('--kex-mode', default='strict', choices=store.KEX_MODES)
    ha.add_argument('--via')
    hl = hs.add_parser('list')
    hl.add_argument('--json', action='store_true')
    hr = hs.add_parser('remove')
    hr.add_argument('name')
    inv = sub.add_parser('inventory')
    invs = inv.add_subparsers(dest='sub', required=True)
    invs.add_parser('import').add_argument('file')
    hsc = sub.add_parser('host-script')
    hsc.add_argument('--root', action='append')
    hsc.add_argument('--remove', action='store_true')
    hsc.add_argument('--user', default='sf-files')
    r = sub.add_parser('rule')
    rs = r.add_subparsers(dest='sub', required=True)
    ra = rs.add_parser('add')
    ra.add_argument('--action', required=True, choices=('allow', 'deny'))
    ra.add_argument('--who', action='append', required=True)
    ra.add_argument('--hosts', action='append', required=True)
    ra.add_argument('--paths', action='append', required=True)
    ra.add_argument('--ops', action='append', required=True)
    ra.add_argument('--note')
    ra.add_argument('--at', type=int)
    rs.add_parser('list')
    rs.add_parser('remove').add_argument('n', type=int)
    x = sub.add_parser('index')
    xs = x.add_subparsers(dest='sub', required=True)
    xset = xs.add_parser('set')
    xset.add_argument('--url', required=True)
    xset.add_argument('--token-file', required=True)
    xset.add_argument('--pin')
    xset.add_argument('--cafile')
    xs.add_parser('show')
    xs.add_parser('test')
    sub.add_parser('scan-saves').add_argument('which', choices=('binary', 'all'))
    c = sub.add_parser('ca')
    c.add_subparsers(dest='sub', required=True).add_parser('show')
    a = sub.add_parser('audit')
    asub = a.add_subparsers(dest='sub', required=True)
    asub.add_parser('verify')
    at = asub.add_parser('tail')
    at.add_argument('--limit', type=int, default=50)
    au = sub.add_parser('authelia')
    aus = au.add_subparsers(dest='what', required=True)
    user = aus.add_parser('user').add_subparsers(dest='sub', required=True)
    ua = user.add_parser('add')
    ua.add_argument('name')
    ua.add_argument('--role', required=True, choices=authn.ROLES)
    user.add_parser('passwd').add_argument('name')
    user.add_parser('remove').add_argument('name')
    user.add_parser('list')
    return p


COMMANDS = {'init': _init, 'serve': _serve, 'healthcheck': _healthcheck, 'host': _host, 'inventory': _inventory, 'host-script': _host_script,
            'rule': _rule, 'index': _index, 'ca': _ca, 'scan-saves': _scan_saves, 'audit': _audit, 'authelia': _authelia}


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        return COMMANDS[args.cmd](args)
    except (store.StoreError, rules_mod.RuleError, ValueError, OSError, authn.AutheliaError) as exc:
        print(f'storageforge-files: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
