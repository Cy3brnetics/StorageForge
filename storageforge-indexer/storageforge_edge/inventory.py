"""The edge controller's crypto inventory: every place it uses public-key crypto, and what each uses, in the main controller's form
(storageforge_index/cryptoinventory.py: the same statuses, the same rule). By the owner's directive of 2026-12-03 StorageForge is
post-quantum everywhere, and classical crypto is allowed only as a recorded exception or where no post-quantum option exists, each
listed here with why. The page shows it (Crypto tab) and so does `storageforge-edge crypto`. What the page shows names no product
(white-label): a command is named by its subcommand only, as run on the controller's command line.

ACCOUNTED, at the end, maps each file of the edge controller (and its image's scripts) that names a classical public-key primitive
to the row that covers it. The guard (tests/test_edge_tls.py) scans them with the main controller's patterns and fails on a use no
row accounts for.
"""
from __future__ import annotations

import json
import time

from . import store, tls

STATUSES = ('pq', 'hybrid', 'classical-exception', 'classical-no-pq', 'needs-action')


def row(id: str, area: str, item: str, mechanism: str, status: str, detail: str = '', action: str = '') -> dict:
    assert status in STATUSES, status
    return {'id': id, 'area': area, 'item': item, 'mechanism': mechanism, 'status': status, 'detail': detail, 'action': action}


def _day(ts) -> str:
    return time.strftime('%Y-%m-%d', time.gmtime(int(ts))) if ts else ''


def _json_setting(conn, key: str) -> dict:
    try:
        return json.loads(store.get_setting(conn, key) or '{}')
    except ValueError:
        return {}


def _network_rows(conn) -> list[dict]:
    """The edge network: WireGuard's X25519, a recorded exception with a preshared key on every pair; the keys themselves; and how
    they reach the nodes, sealed to each one with X25519 + ML-KEM-1024."""
    from . import edgenet
    st = edgenet.status(conn)
    pairs = st['pairs']
    bare = [p for p in pairs if not p['psk']]
    nodes = conn.execute('SELECT count(*), count(seal_public) FROM edge_nodes').fetchone()
    detail = ('Made on each node; only the public key leaves it. WireGuard has no post-quantum handshake, so every exit and site pair '
              'also shares a preshared key (below), which a quantum computer does not break.')
    if bare:
        out = [row('wireguard-node-keys', 'WireGuard', 'The edge network\'s handshakes', 'X25519', 'needs-action',
                   f'{detail} {len(bare)} of {len(pairs)} pair(s) have none yet: '
                   + '; '.join(f'{" and ".join(p["ends"])}: {p["why"]}' for p in bare[:5]),
                   'Publish again (net publish on the controller\'s command line); enrol again any node that has no seal key')]
    else:
        out = [row('wireguard-node-keys', 'WireGuard', 'The edge network\'s handshakes', 'X25519 + a preshared key per pair', 'classical-exception',
                   f'{detail} Recorded exception: WireGuard is classical. {len(pairs)} pair(s), each with its preshared key.')]
    out.append(row('edge-net-psk', 'WireGuard', 'Preshared keys, one per exit and site pair', '256-bit symmetric, mixed into the handshake', 'pq',
                   'Made by the controller when a pair first needs one, or when asked again (net renew-psk). Not kept: only the copies '
                   'sealed to the two ends are.'))
    out.append(row('psk-delivery', 'WireGuard', 'How a preshared key reaches a node', 'X25519 + ML-KEM-1024, HKDF-SHA512, AES-256-GCM', 'hybrid',
                   f'Sealed to each node\'s seal key, made on the node and pinned at enrolment. {nodes[1]} of {nodes[0]} node(s) have one'
                   + ('; a node without one gets no peers until it is enrolled again.' if nodes[1] < nodes[0] else '.')))
    from . import edgepath
    staged = edgepath.staged(conn)
    out.append(row('relay-paths', 'WireGuard', 'Relay paths and a relay\'s forwards, sent to the nodes',
                   'Ed25519 + ML-DSA-87, both halves required; a seq and an expiry', 'hybrid',
                   'Each file is signed on its own by the controller\'s key, inside the signed bundle. A node steers and a relay forwards '
                   'only by a file whose two halves verify against the key it pinned at enrolment: one without the post-quantum half is '
                   f'refused as one with none. {len(staged)} relay port(s) staged.'))
    out.append(row('relay-forward', 'WireGuard', 'Relays: exits, and sites given relay', 'no keys held: sealed WireGuard packets copied, one hop',
                   'pq', 'A relay rewrites the addresses of packets that stay sealed end to end with the pair\'s own keys and preshared '
                   'key; it can drop them, never read or forge them. No new key or secret.'))
    return out


def _exit_rows(conn) -> list[dict]:
    """The exits: what a visitor's browser meets. The key exchange is hybrid first; the public certificate is classical, as every
    certificate a browser accepts is."""
    from . import compile_nginx
    exits = conn.execute("SELECT count(*) FROM edge_nodes WHERE kind = 'exit'").fetchone()[0]
    served = conn.execute("SELECT count(*) FROM edge_resources r WHERE protocol IN ('http', 'https') "
                          'AND EXISTS (SELECT 1 FROM edge_resource_exits x WHERE x.resource = r.name)').fetchone()[0]
    first = compile_nginx.GROUPS.split(':')[0]
    return [
        row('exit-tls', 'Exits', 'Visitors to a published resource (https)', f'TLS 1.2 and 1.3, {first} first, then classical groups', 'hybrid',
            f'Each exit offers {compile_nginx.GROUPS.replace("/", ", then ")}: a browser that knows the hybrid group gets it, an older '
            f'one falls back to classical. {served} HTTP resource(s) on {exits} exit(s). Recorded exception: the classical fallback stays, '
            'or older visitors could not connect at all.'),
        row('exit-certificate', 'Exits', 'Public certificates of published resources', 'ECDSA P-384 (ACME, HTTP-01)', 'classical-exception',
            'Issued by a public authority (Let\'s Encrypt unless set otherwise) to a key made on the exit. Recorded exception: no public '
            'authority issues a post-quantum certificate and no browser would accept one. Until the first is issued the exit serves a '
            'self-signed ECDSA one.'),
        row('exit-signin', 'Exits', 'The exit to its own sign-in (Authelia), and the portal', f'TLS 1.3, {first} first; a self-signed ECDSA P-256 '
            'certificate made on the exit', 'hybrid',
            'nginx asks the exit\'s Authelia about each request that needs a sign-in, and publishes its portal, over loopback TLS 1.3 '
            '(Go\'s TLS takes the hybrid group). Visitors reach the portal as any resource (the row above). The certificate\'s '
            'signature is classical, trusted by being on 127.0.0.1 in the same container.'),
        row('signin-users', 'Exits', 'The sign-in\'s users file, sent to each exit with a portal', 'sealed: X25519 + ML-KEM-1024, '
            'HKDF-SHA512, AES-256-GCM', 'hybrid',
            'Argon2id hashes of the people who sign in to resources (not the controller\'s own admins), sealed to each exit\'s seal key '
            'inside its signed bundle; only that exit opens it.'),
        row('exit-to-target', 'Exits', 'From the exit to a target (protocol https)', f'TLS 1.2 and 1.3, {first} first', 'hybrid',
            'Inside the edge network\'s WireGuard tunnel; the exit offers the hybrid groups to a target that speaks TLS. The target\'s '
            'certificate is not checked: the tunnel, with its preshared key, is what carries trust there.'),
        *_worker_rows(conn, first),
    ]


# workerd's own outbound TLS offers classical key exchange only (its project's issue on post-quantum key exchange for self-hosted
# workerd was open on 2026-12-12), so a worker never makes TLS itself: its fetch() reaches only the exit's nginx, which makes it.
WORKER_OUTBOUND_EXCEPTION = (
    'Exception recorded on 2026-12-12, when workers on the exits were built at the owner\'s direction. A worker\'s fetch() to an '
    'outbound host named for it goes to the exit\'s nginx over the internal workers network (plain HTTP between two containers on '
    'one host), and nginx makes the TLS: {first} and the other hybrid groups first, the host\'s certificate and name checked. '
    'Why: a host that has no hybrid group gets the classical fallback (X25519, P-384, P-256), or workers could not reach most '
    'APIs at all; workerd\'s own TLS, which is classical only, is never used (its globalOutbound is none or the exit). Until: '
    'the fallback goes when the outbound hosts a worker needs all take ML-KEM; nginx logs the group it got.')


def _worker_rows(conn, first: str) -> list[dict]:
    """Workers on the exits: their code travels in the hybrid-signed bundle; their outbound TLS is the exit's."""
    try:
        n = conn.execute('SELECT count(*) FROM edge_worker_attach').fetchone()[0]
        hosts = sorted({h for (d,) in conn.execute('SELECT v.definition_json FROM edge_worker_attach a JOIN edge_workers w ON w.name = a.worker '
                                                   'JOIN edge_worker_versions v ON v.worker = w.name AND v.version = w.version').fetchall()
                        for h in (json.loads(d).get('outbound') or [])})
    except Exception:          # a database from before workers (migration 12): no worker anywhere
        n, hosts = 0, []
    return [
        row('exit-worker-code', 'Exits', 'Workers\' code, sent to the exits', 'in the signed bundle: Ed25519 + ML-DSA-87; each module and '
            'the version by SHA-256', 'hybrid',
            f'The exit checks every module and the whole version against the SHA-256 the signed bundle names before it writes anything, '
            f'and the worker container checks the sums again before it runs it. {n} resource(s) with a worker.'),
        row('exit-worker-outbound', 'Exits', 'Workers to their outbound hosts', f'TLS 1.2 and 1.3 made by the exit\'s nginx, {first} first, '
            'then classical', 'classical-exception', WORKER_OUTBOUND_EXCEPTION.format(first=first)
            + (f' Outbound hosts in use: {", ".join(hosts[:20])}{" and more" if len(hosts) > 20 else ""}.' if hosts else ' No outbound host is in use.')),
    ]


def _device_rows(conn) -> list[dict]:
    """Remote devices (edgedevices.py): WireGuard's X25519 with a preshared key on every device; the preshared keys; and the keys
    made here for "make it for me", each a recorded exception."""
    total, made, bare = conn.execute("SELECT count(*), coalesce(sum(key_made_here), 0), "
                                     "coalesce(sum(CASE WHEN psk_json = '' THEN 1 ELSE 0 END), 0) FROM edge_devices").fetchone()
    out = [row('wireguard-device-keys', 'Remote devices', 'Each phone\'s or laptop\'s tunnel to its exit',
               'X25519 + a preshared key per device', 'classical-exception' if not bare else 'needs-action',
               f'WireGuard, as the apps on phones and laptops have it: its handshake is classical. Recorded exception: no WireGuard app '
               f'has a post-quantum handshake, so every device also has its own preshared key (below). {total} device(s).',
               'Revoke the devices without a preshared key and add them again' if bare else '')]
    out.append(row('device-psk', 'Remote devices', 'Preshared keys, one per device', '256-bit symmetric, mixed into the handshake; '
                   'sealed to the exit with X25519 + ML-KEM-1024', 'pq',
                   'Made by the controller when the device is added and shown once in its configuration file; kept only sealed to its exit\'s '
                   'seal key, never in the clear, never in the audit log.'))
    if made:
        out.append(row('device-key-made-here', 'Remote devices', '"Make it for me": a device key made by the controller', 'X25519',
                       'classical-exception',
                       f'Recorded exception: {made} device(s) had their private key made here, shown once in the configuration file and '
                       'QR code, and never stored; only the public key is kept. Pasting the public key a device made itself keeps the private '
                       'key on the device.', 'Prefer pasting the device\'s own public key'))
    else:
        out.append(row('device-key-made-here', 'Remote devices', '"Make it for me": a device key made by the controller', 'none made',
                       'pq', 'Every device key was made on its device; only public keys reached the controller.'))
    return out


def _monitor_rows(conn) -> list[dict]:
    """Logs from the nodes, and alerts out of the controller (monitor.py)."""
    from . import monitor
    n = monitor.notify_settings(conn)
    channels = [c for c, on in (('webhook', n['webhook']), ('email', n['email']['to'] and n['email']['host'])) if on]
    out = [row('node-logs', 'Monitoring', 'Logs and status from the nodes', 'the API\'s TLS (above), each batch signed Ed25519 + ML-DSA-87',
               'hybrid', 'Sent over the same TLS connection as the bundles, and signed as every request a node makes. No request or '
                         'response body, no query string, no cookie is ever in them.')]
    if channels:
        out.append(row('alerts-out', 'Monitoring', f'Alerts sent out ({", ".join(channels)})',
                       'TLS 1.2 and 1.3, X25519MLKEM768 offered first (OpenSSL 3.5), the server\'s certificate checked', 'classical-exception',
                       'Recorded exception: the webhook\'s server and the mail server choose. Most mail servers, and many webhook '
                       'receivers, answer only classical groups today; the alert text has no secret in it. Email goes only over '
                       'STARTTLS, never in the clear.'))
    else:
        out.append(row('alerts-out', 'Monitoring', 'Alerts sent out', 'none set up: nothing leaves the controller', 'pq',
                       'Once a webhook or an email is set (Alerts), this row says how they are reached: TLS with the hybrid group offered '
                       'first, recorded as an exception because the receiving server chooses.'))
    return out


def _dns_rows(conn) -> list[dict]:
    """Domains and their DNS (edgedns.py): DNSSEC, zone transfers to the exits, the providers' APIs, the hidden primary's API behind
    the link, and the keys for the PowerDNS-compatible API (pdnsapi.py)."""
    from . import dnsproviders, edgedns, link
    rows = edgedns.domains(conn)
    signed = [f'{r["name"]} ({edgedns.algorithm_text(r["dnssec_algorithm"])})' for r in rows if r['dnssec']]
    used = sorted({r['dnssec_algorithm'] for r in rows if r['dnssec']}) or [dnsproviders.DNSSEC_DEFAULT]
    exits = [r['name'] for r in rows if r['hosting'] == 'exits']
    providers = sorted({r['provider'] for r in rows if r['hosting'] == 'provider' and r['provider']})
    keys = conn.execute('SELECT count(*) FROM edge_dns_keys').fetchone()[0]
    first = link.GROUPS.split(':')[0]
    out = [row('dns-dnssec', 'Domains', 'DNSSEC signatures of domains served by the exits',
               '; '.join(f'{dnsproviders.DNSSEC_ALGORITHMS[n][1]} (algorithm {n})' for n in used),
               'classical-exception' if signed else 'pq',
               (f'Recorded exception: DNSSEC has no post-quantum algorithm a resolver validates. Signed: {", ".join(signed)}. Without '
                'it a resolver cannot tell a forged answer; with it the signature is classical.') if signed else
               'No domain is signed. DNSSEC, when turned on for a domain, is classical (ECDSA P-256, P-384 or Ed25519), a recorded exception: no '
               'post-quantum algorithm is one a resolver validates.'),
           row('dns-tsig', 'Domains', 'Zone transfers and NOTIFY between the hidden primary and the exits', 'TSIG HMAC-SHA256, inside the '
               'edge network\'s WireGuard (X25519 + a preshared key)', 'classical-exception',
               f'Each exit has its own 256-bit TSIG key, sealed to it with X25519 + ML-KEM-1024. HMAC is symmetric, which a quantum '
               f'computer does not break; recorded as an exception because DNS defines no post-quantum transfer protection. The primary signs its NOTIFY with '
               f'the same key, and the exit takes none without it. Domains on exits: {", ".join(exits) or "none"}.'),
           row('dns-primary-api', 'Domains', 'The controller to the hidden primary\'s API', f'TLS 1.3, {first} first; a self-signed '
               'ECDSA P-256 certificate, pinned', 'hybrid',
               'The link (nginx) offers the hybrid groups first; the controller pins the certificate the link\'s volume holds. The '
               'primary\'s own API listens on 127.0.0.1 only.'),
           row('dns-keys', 'Domains', 'Keys for the PowerDNS-compatible API (Proxmox, ACME clients)', 'random 256-bit keys, kept as '
               'SHA-256; over the page\'s TLS (tls-api)', 'pq',
               f'{keys} key(s). Each is scoped to zones, names and types; reached on private networks only.')]
    if providers:
        out.append(row('dns-provider-tls', 'Domains', f'DNS providers\' APIs ({", ".join(providers)})', 'TLS 1.2 and 1.3, '
                       'X25519MLKEM768 offered first (OpenSSL 3.5), the server\'s certificate checked', 'classical-exception',
                       'Recorded exception: the provider\'s server chooses the group, and most answer only classical ones today. The '
                       'token is sealed here (X25519 + ML-KEM-1024) and sent only to the provider. OVH\'s request signature is SHA-1 '
                       'of the secret and the request (its API defines no other); RFC 2136 updates are signed with TSIG HMAC.'))
    else:
        out.append(row('dns-provider-tls', 'Domains', 'DNS providers\' APIs', 'none in use', 'pq',
                       'Once a domain\'s DNS lives at a provider, this row says how its API is reached: TLS with the hybrid group '
                       'offered first, recorded as an exception because the provider\'s server chooses.'))
    return out


def inventory(ctl, conn) -> dict:
    out = []
    nodes = conn.execute('SELECT kind, count(*) FROM edge_nodes GROUP BY kind').fetchall()
    out.append(row('signing-key', 'Signatures', 'The controller\'s signing key', 'Ed25519 + ML-DSA-87', 'hybrid',
                   f'Signs every bundle, and the statement that names its TLS certificate. Fingerprint {ctl.fingerprint[:16]}…'))
    out.append(row('node-keys', 'Signatures', 'Each node\'s signing key', 'Ed25519 + ML-DSA-87', 'hybrid',
                   f'Made on the node, pinned at enrolment; every request a node sends is signed with it. '
                   f'{", ".join(f"{n} {k}(s)" for k, n in nodes) or "No node"} enrolled.'))

    check = _json_setting(conn, 'tls_check')
    groups = ', '.join(tls.HYBRIDS)
    if check.get('hybrid') is True:
        out.append(row('tls-api', 'TLS', 'The web page and API (https)', f'{check.get("group")} (offered: {groups}, then classical)', 'hybrid',
                       f'Checked {_day(check.get("at"))} at {check.get("address")}: {check.get("note") or ""}'.strip()))
    elif check.get('hybrid') is False:
        out.append(row('tls-api', 'TLS', 'The web page and API (https)', check.get('group') or 'classical', 'needs-action',
                       f'Checked {_day(check.get("at"))}: {check.get("note") or ""}'.strip(),
                       'Run the controller with an OpenSSL of 3.5 or later (the image has it), then tls check on its command line'))
    else:
        out.append(row('tls-api', 'TLS', 'The web page and API (https)', f'{groups} first (OpenSSL 3.5 defaults)', 'needs-action',
                       f'Not checked yet{": " + check["note"] if check.get("note") else ""}.',
                       'tls check on the controller\'s command line (serve checks itself once it is up)'))
    try:
        cert = tls.info(ctl.tls_dir)
        mech = f'{cert["algorithm"]} ({"self-signed" if cert["self_signed"] else "your certificate"})'
        detail = (f'SHA-256 {cert["sha256_colons"][:23]}…, until {_day(cert["not_after"])}. No browser accepts a post-quantum '
                  'certificate yet; the key exchange above is what protects recorded traffic. Nodes do not trust it alone: they pin it '
                  'through a statement signed with the controller\'s hybrid key.')
    except (OSError, tls.TlsError) as exc:
        mech, detail = 'not there', f'{exc}'
    out.append(row('tls-certificate', 'TLS', 'The web page\'s certificate', mech, 'classical-no-pq', detail))

    out.append(row('tls-internal', 'TLS', 'Inside the stack: proxy to controller, proxy and controller to Authelia',
                   f'TLS 1.3, {tls.HYBRIDS[0]} first; an internal ECDSA P-256 certificate', 'hybrid',
                   'Every hop inside the compose network is TLS too, never plain HTTP: nginx offers the hybrid groups, the controller\'s '
                   'and Authelia\'s (Go) servers take X25519MLKEM768. The internal certificate is trusted by name and by itself alone. '
                   'Its signature is classical, as every certificate\'s is: the row above.'))
    out.append(row('signin-passwords', 'Sign-in (Authelia)', 'Passwords', 'argon2id (m=64 MiB, t=3, p=4)', 'pq',
                   'Hashes in the sign-in service\'s users file: not public-key crypto, so a quantum computer does not break them.'))
    out.append(row('signin-totp', 'Sign-in (Authelia)', 'One-time codes (TOTP)', 'HMAC-SHA1, 6 digits, 30 s (RFC 6238)', 'pq',
                   'A shared secret, symmetric: not public-key crypto. Kept encrypted in Authelia\'s database (AES-256-GCM, its storage key).'))
    out.append(row('signin-webauthn', 'Sign-in (Authelia)', 'Security keys (FIDO2, WebAuthn)', 'ES256: ECDSA P-256 (as the key offers)',
                   'classical-no-pq', 'FIDO2 tokens have no post-quantum algorithm yet. A key is a second factor after the password, never '
                   'the only one, and the signature is checked live, so a later quantum attack on a recording gains nothing.'))
    out.append(row('sessions-audit', 'Symmetric crypto', 'Sign-in sessions and the audit chain', 'random session ids; HMAC-SHA256, 256-bit keys',
                   'pq', 'Authelia\'s session cookie is a random id held server-side; audit.key is 32 random bytes and never leaves the data folder.'))
    out += _network_rows(conn)
    out += _exit_rows(conn)
    out += _device_rows(conn)
    from . import compile_nginx, devicedns, exitdoh, sitedns
    out += devicedns.inventory_rows(conn, row, compile_nginx.GROUPS.split(':')[0])
    out += sitedns.inventory_rows(conn, row, exitdoh.DIRECT_GROUPS.replace('/', ':').split(':')[0])
    out += _monitor_rows(conn)
    out += _dns_rows(conn)

    last = _json_setting(conn, 'last_backup')
    if not last:
        out.append(row('backup', 'Backups', 'Backups (age)', 'none made yet', 'needs-action', '',
                       'backup --out FILE on the controller\'s command line (a passphrase), or --recipient age1pq1… (from age-keygen -pq)'))
    elif last.get('encryption') == 'passphrase':
        out.append(row('backup', 'Backups', 'Backups (age)', 'age scrypt passphrase, ChaCha20-Poly1305', 'pq',
                       f'Last made {_day(last.get("at"))} by {last.get("by")}: symmetric, 256-bit keys.'))
    elif last.get('encryption') == 'age-pq':
        out.append(row('backup', 'Backups', 'Backups (age)', 'age mlkem768x25519: ML-KEM-768 + X25519', 'hybrid',
                       f'Last made {_day(last.get("at"))} by {last.get("by")}. Exception to ML-KEM-1024: age\'s post-quantum recipient is '
                       'ML-KEM-768, the only one it has.'))
    else:
        out.append(row('backup', 'Backups', 'Backups (age)', 'age X25519 or an ssh key', 'classical-exception',
                       f'Exception by {last.get("by")} on {_day(last.get("at"))}, until the next backup: a classical recipient, allowed with '
                       '--allow-classical-recipient.', 'Make the next backup for an age1pq1… recipient (age-keygen -pq)'))
    summary = {s.replace('-', '_'): sum(1 for r in out if r['status'] == s) for s in STATUSES}
    return {'generated_at': int(time.time()), 'summary': summary, 'rows': out}


# A file (from storageforge-indexer/) → {primitive: the id of the row that covers it, or a tuple of ids}. inventory.py itself is skipped.
SCAN = (('storageforge_edge', ('.py', '.js', '.html', '.css')), ('docker/edge', ('.sh', '.conf')), ('docker/edge-site', ('.sh', '.yml')),
        ('docker/edge-exit', ('.sh', '.yml')))
SCAN_SKIP = ('storageforge_edge/inventory.py',)
ACCOUNTED = {
    'storageforge_edge/__init__.py': {'ed25519': 'signing-key', 'x25519': 'psk-delivery'},
    'storageforge_edge/keys.py': {'ed25519': ('signing-key', 'node-keys'), 'x25519': 'wireguard-node-keys'},
    'storageforge_edge/seal.py': {'x25519': 'psk-delivery'},
    'storageforge_edge/edgenet.py': {'x25519': 'wireguard-node-keys'},
    'storageforge_edge/tokens.py': {'x25519': 'wireguard-node-keys'},
    'storageforge_edge/bundles.py': {'ed25519': 'signing-key'},
    'storageforge_edge/tls.py': {'x25519': 'tls-api', 'nist-curve': ('tls-api', 'tls-certificate'), 'ecdsa': 'tls-certificate',
                                 'ed25519': 'signing-key', 'rsa': 'tls-certificate'},
    'storageforge_edge/node.py': {'x25519': ('tls-api', 'psk-delivery'), 'nist-curve': 'tls-api'},
    'storageforge_edge/backup.py': {'x25519': 'backup', 'ed25519': 'backup', 'rsa': 'backup', 'age': 'backup', 'webauthn': 'signin-webauthn'},
    'storageforge_edge/authelia.py': {'webauthn': 'signin-webauthn', 'x25519': 'tls-internal'},
    'storageforge_edge/plans.py': {'webauthn': 'signin-webauthn'},
    'storageforge_edge/web.py': {'webauthn': 'signin-webauthn'},
    'storageforge_edge/cli.py': {'age': 'backup', 'ed25519': 'signing-key', 'x25519': 'backup'},
    'storageforge_edge/static/edge.js': {'webauthn': 'signin-webauthn', 'ed25519': 'signing-key'},
    'storageforge_edge/compile_nginx.py': {'x25519': ('exit-tls', 'exit-to-target', 'exit-signin'), 'ecdh': 'exit-tls',
                                           'nist-curve': ('exit-tls', 'exit-to-target')},
    'storageforge_edge/edgelogin.py': {'x25519': 'signin-users'},
    'storageforge_edge/edgedevices.py': {'x25519': ('wireguard-device-keys', 'device-key-made-here', 'device-psk')},
    'storageforge_edge/exit.py': {'ecdsa': 'exit-certificate', 'nist-curve': 'exit-certificate', 'webauthn': 'signin-webauthn'},
    'storageforge_edge/exitdoh.py': {'ecdsa': ('device-dns-ca', 'site-dns-ca'), 'nist-curve': ('device-dns-ca', 'site-dns-tls'),
                                     'x25519': 'site-dns-tls'},
    'storageforge_edge/sitedns.py': {'ecdsa': 'site-dns-ca', 'nist-curve': 'site-dns-ca', 'x25519': 'site-dns-tls'},
    'storageforge_edge/site.py': {'ecdsa': 'site-dns-ca', 'nist-curve': 'site-dns-ca'},
    'storageforge_edge/devicedns.py': {'ecdsa': 'device-dns-ca', 'nist-curve': 'device-dns-ca', 'x25519': 'device-dns-tls'},
    'storageforge_edge/monitor.py': {'x25519': 'alerts-out'},
    'storageforge_edge/dnsproviders.py': {'x25519': 'dns-provider-tls', 'ecdsa': 'dns-dnssec', 'nist-curve': 'dns-dnssec',
                                          'ed25519': 'dns-dnssec', 'rsa': 'dns-dnssec'},
    'storageforge_edge/edgedns.py': {'x25519': ('dns-tsig', 'dns-provider-tls'), 'ecdsa': 'dns-dnssec', 'nist-curve': 'dns-dnssec',
                                     'ed25519': 'dns-dnssec', 'rsa': 'dns-dnssec'},
    'storageforge_edge/link.py': {'x25519': 'dns-primary-api', 'nist-curve': 'dns-primary-api'},
    'docker/edge/nginx.conf': {'x25519': ('tls-api', 'tls-internal'), 'ecdh': 'tls-api', 'nist-curve': ('tls-api', 'tls-internal')},
}
