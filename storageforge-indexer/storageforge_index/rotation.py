"""Change every key StorageForge holds, for when one may have leaked.

What it changes by itself, each step only once the one before it worked:

- **SSH keys in the vault.** For each key that a scan or deploy would use on a host now: a new key is made in the vault, its public half is
  added to that account's authorized_keys over the old key, and a login with the new key is tried on every one of those hosts. Then
  the bindings of the hosts that take it are moved to the new key, and the old key's line is taken out of each of those authorized_keys (over
  the new key). A host that does not take the new key keeps the old one: the new line is taken off it, its bindings stay, and the old key
  stays in the vault while any binding uses it (the result lists the hosts left). With no binding left on it the old key is deleted and the
  new key takes its name, so nothing that names it changes.
- **Web sessions**: all of them end, so everyone signs in again.
- **Invites**: every one not yet used is revoked.
- **The vault's own secret**, when a new one is given: every key is wrapped again under it.

What it cannot change, and lists with what to do: the session secret and the TLS certificate (files the stack reads at start), the report
tokens of deployed jobs, schedules and remote nodes (a deploy issues new ones), each host's scan signing key, the passwords of network
devices, and the addresses alerts are sent to. None of those is in the database in a form that can be replaced from here.

plan() says what would happen and changes nothing. apply() does it and returns the same shape with what happened.
"""
from __future__ import annotations

import base64
import shlex
import subprocess
import time

from . import authelia, invites
from .keyinstall import key_session
from .remote import RemoteError
from .vault import NoBinding, Vault, VaultError

ACTIONS = ('scan', 'checksum', 'deploy', 'console')
NEXT = '{name}.rotating'              # the new key's name while it is being installed


class RotationError(RuntimeError):
    pass


def key_hosts(v: Vault, conn) -> dict[str, list[dict]]:
    """Each vault key -> the scanned hosts and accounts that a scan, checksum or deploy reaches with it now."""
    out: dict[str, list[dict]] = {}
    for hostname, ssh_host, ip, _user, _port in conn.all('SELECT hostname, ssh_host, ip_address, ssh_user, ssh_port FROM hosts ORDER BY hostname'):
        target = ssh_host or ip or hostname
        seen = set()
        for action in ACTIONS:
            try:
                b = v.resolve(target, action)
            except NoBinding:
                continue
            if (b.key_name, b.user, b.port) in seen:
                place = next(x for x in out[b.key_name] if x['host'] == hostname and x['user'] == b.user and x['port'] == b.port)
                if b.binding_id not in place['bindings']:
                    place['bindings'].append(b.binding_id)
                continue
            seen.add((b.key_name, b.user, b.port))
            out.setdefault(b.key_name, []).append({'host': hostname, 'address': target, 'user': b.user, 'port': b.port, 'bindings': [b.binding_id]})
    return out


def _blob(public_line: str) -> str:
    """The base64 part of an OpenSSH public key line: what identifies it in authorized_keys, whatever the options and comment."""
    parts = public_line.split()
    for p in parts:
        if p.startswith('AAAA'):
            base64.b64decode(p, validate=True)
            return p
    raise RotationError('not an OpenSSH public key line')


def _run(v: Vault, conn, key_name: str, place: dict, command: str) -> str:
    """One command on a host's account, logged in with the named vault key, to a host key already pinned."""
    key_id = conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n', {'n': key_name})
    if key_id is None:
        raise RotationError(f'no key named {key_name}')
    from .pqpolicy import host_named           # the host's own exception decides its key exchange, not whatever shares its address
    with key_session(v, key_id, 'rotate', place['address'], place['user'], place['port'], ttl=120,
                     subject=host_named(conn, place.get('host')), conn=conn) as t:
        try:
            return t.run(command, timeout=60) or ''
        except (RemoteError, subprocess.TimeoutExpired) as exc:
            raise RotationError(f'{place["user"]}@{place["host"]}: {str(exc)[:200]}') from None


def add_line(public_line: str) -> str:
    from .keyinstall import restricted_line
    q = shlex.quote(restricted_line(public_line))          # the new key goes in restricted, as a first install writes it
    return ('umask 077; mkdir -p "$HOME/.ssh" && touch "$HOME/.ssh/authorized_keys" && '
            f'{{ grep -qxF -- {q} "$HOME/.ssh/authorized_keys" || printf "%s\\n" {q} >>"$HOME/.ssh/authorized_keys"; }} && echo added')


def drop_line(blob: str) -> str:
    """Every line that holds this key goes; the file keeps its owner and mode because it is written in place."""
    q = shlex.quote(blob)
    return ('f="$HOME/.ssh/authorized_keys"; [ -f "$f" ] || { echo dropped; exit 0; }; t=$(mktemp) || exit 1; '
            f'grep -vF -- {q} "$f" >"$t"; cat "$t" >"$f" && rm -f "$t" && echo dropped')


def _login_works(v: Vault, conn, key_name: str, place: dict) -> bool:
    try:
        return 'ok' in _run(v, conn, key_name, place, 'echo ok')
    except RotationError:
        return False


def rotate_key(v: Vault, conn, name: str, places: list[dict]) -> dict:
    """See the module's first point. Returns {'key', 'hosts', 'ok', 'steps': [...]}, and never leaves a host without a key that works."""
    steps: list[str] = []
    rows = conn.all('SELECT key_id, key_type, public_key, comment FROM ssh_keys WHERE name = :n', {'n': name})
    if not rows:
        return {'key': name, 'hosts': places, 'ok': False, 'steps': ['no such key']}
    old_id, kind, old_public, comment = rows[0]
    nxt = NEXT.format(name=name)
    v.remove_key(nxt)                                         # a run that stopped half-way left one
    v.generate_key(nxt, 'rsa' if kind == 'ssh-rsa' else 'ed25519', comment)       # an ECDSA key comes back as ed25519: the vault makes those two
    new_public = v.public_key(nxt)
    good: list[dict] = []
    bad: list[dict] = []
    for p in places:                                          # a host that does not take the new key does not stop the others
        added = False
        try:
            if 'added' not in _run(v, conn, name, p, add_line(new_public)):
                raise RotationError(f'{p["user"]}@{p["host"]}: the new key was not added')
            added = True
            if not _login_works(v, conn, nxt, p):
                raise RotationError(f'{p["user"]}@{p["host"]}: the new key was added but does not log in')
        except RotationError as exc:
            if added:                                         # take the new line back off, over the old key that still works
                try:
                    _run(v, conn, name, p, drop_line(_blob(new_public)))
                except RotationError:
                    steps.append(f'{p["user"]}@{p["host"]}: could not take the new key back off: remove it by hand')
            bad.append(p)
            steps.append(f'{exc}: this host stays on the old key')
            continue
        good.append(p)
        steps.append(f'{p["user"]}@{p["host"]}: the new key logs in')
    if not good:
        v.remove_key(nxt)
        return {'key': name, 'hosts': places, 'ok': False, 'left': sorted({p['host'] for p in bad}),
                'steps': steps + ['stopped: no host took the new key. The old key is unchanged and still bound']}
    new_id = conn.scalar('SELECT key_id FROM ssh_keys WHERE name = :n', {'n': nxt})
    # Only the bindings whose every host took the new key move. A pattern that also reaches a host that did not take it stays on the old key.
    held = {b for p in bad for b in p.get('bindings', [])}
    move = {b for p in good for b in p.get('bindings', [])} - held
    for b in sorted(move):
        conn.execute('UPDATE key_bindings SET key_id = :new WHERE binding_id = :b AND key_id = :old', {'new': new_id, 'b': b, 'old': old_id})
    steps.append(f'{len(move)} binding(s) moved to the new key')
    blob = _blob(old_public)
    for p in good:
        if not set(p.get('bindings', [])) <= move:
            steps.append(f'{p["user"]}@{p["host"]}: the old key stays in authorized_keys, a binding there still uses it')
            continue
        try:
            _run(v, conn, nxt, p, drop_line(blob))
            steps.append(f'{p["user"]}@{p["host"]}: the old key is out of authorized_keys')
        except RotationError as exc:
            steps.append(f'the old key could not be taken off: {exc}. Remove the line ending in its fingerprint by hand')
    left = sorted({p['host'] for p in bad} | {p['host'] for p in good if not set(p.get('bindings', [])) <= move})
    still = conn.scalar('SELECT count(*) FROM key_bindings WHERE key_id = :k', {'k': old_id})
    if still:
        # The old key is kept while any binding still uses it; the new one gets a name of its own until a later run finishes the job.
        new_name = f'{name}.rotated-{int(time.time())}'
        conn.execute('UPDATE ssh_keys SET name = :n, rotated_at = :t WHERE key_id = :k', {'n': new_name, 't': int(time.time()), 'k': new_id})
        steps.append(f'the old key stays in the vault: {still} binding(s) still use it' + (f' (hosts left on it: {", ".join(left)})' if left else '')
                     + f'. The new key is called {new_name}; run this again once those hosts take a new key')
    else:
        v.remove_key(name)
        conn.execute('UPDATE ssh_keys SET name = :n, rotated_at = :t WHERE key_id = :k', {'n': name, 't': int(time.time()), 'k': new_id})
        steps.append(f'the old key is deleted from the vault, and the new one is called {name}')
    return {'key': name, 'hosts': places, 'ok': not still, 'left': left, 'steps': steps,
            'fingerprint': conn.scalar('SELECT fingerprint FROM ssh_keys WHERE key_id = :k', {'k': new_id})}


MANUAL = [
    ('session secret', 'Sessions are signed with it. Make a new one and restart: delete secrets/session_secret, run docker/init-secrets.sh, '
                       'then docker compose up -d. Everyone signs in again (this run already ended every session).'),
    ('TLS certificate', 'Delete secrets/tls_cert and secrets/tls_key, run docker/init-secrets.sh and restart; browsers ask to trust the new one.'),
    ('vault secret', 'Wrap every key under a new one: set STORAGEFORGE_VAULT_NEW_SECRET (32 characters or more) and run this again, or run '
                     'vault rotate-secret. Then put the new value in secrets/vault_secret and restart. Keep a copy: without it the vault cannot be opened.'),
    ('report tokens', 'Deployed jobs, schedules and remote nodes report with a token each, kept here only as a hash. Deploy them again from the '
                      'web UI and each gets a new one; the old one stops working at that deploy.'),
    ('scan signing keys', 'Each host signs its scans with a key of its own. On a host you doubt: delete /usr/local/lib/storageforge/scan-sign*, '
                          'run the scan access script again, and forget the old key here (access signing --forget <address>).'),
    ('device passwords', 'Router and switch passwords are in the vault as credentials. Change each on the device, then store the new one.'),
    ('alert addresses', 'ntfy topics, Gotify tokens and webhook URLs are secrets to whoever holds them. Make new ones where they are hosted and '
                        'set them under Settings, Alerts.'),
    ('agent keys', 'The agent signing key (storageforge-agent-signing), its ML-DSA-87 twin (storageforge-agent-signing-mldsa87) and its login key '
                   '(storageforge-agentctl) have no rotation of their own: every agent pins them. To replace them, Remove the agent from each host '
                   '(Admin → Agents), remove the three keys under Keys (or vault remove NAME), then Install each host again (Enroll again where it '
                   'was wiped): the first install makes new keys and its setup pins them.'),
    ('SSH CA key', 'The SSH certificate authority (storageforge-ssh-ca) has no rotation of its own. To replace it, remove the key under Keys (or vault '
                   'remove storageforge-ssh-ca), Make the SSH CA again (Keys → SSH certificates), Stage trust on each host and apply the plan, '
                   'which puts the new CA in place of the old one, then issue host and user certificates again. Until a host has the new CA, '
                   'its certificates do not log in there; its key still does.'),
    ('deploy signing key', 'Every host set up for deploys pins the signing key (storageforge-signing) and its ML-DSA-87 twin '
                           '(storageforge-signing-mldsa87) as the only signers storageforge-run takes. To replace them, remove both keys under '
                           'Keys and Set up deploy access on each host again (Admin → Connections, or Deploy), which makes new ones and pins them.'),
    ('Nebula CA keys', 'A Nebula CA key (nebula-ca-NAME, and nebula-ca-NAME.next while rotating) signs that network\'s certificates. '
                       'Rotate with overlap under Keys → SSH certificates → Nebula CAs → Rotate CA (or storageforge-index vault nebula-ca-rotate NAME): '
                       'stage the new CA, apply the nebula plan step so hosts trust both CAs, re-issue host certificates, then promote to retire the old CA.'),
    ('enclave step-up records', 'After rotating the vault secret, re-enroll enclave step-up accounts (Keys → Key enclave or storageforge-index vault stepup-enroll).'),
]


def managed(conn, name: str) -> str | None:
    """The MANUAL entry for a vault key StorageForge makes and depends on with no binding to show for it: the CA and signing keys,
    which hosts pin or certificates carry. None for any other key. A rotation leaves these alone and never calls them unneeded:
    deleting one stops every deploy, agent, certificate or Nebula host that trusts it."""
    from . import deploy, overlaykeys, sfagent, sshcerts
    if name in (sfagent.SIGNING_KEY, sfagent.LOGIN_KEY, sfagent.PQ_KEY):       # PQ_KEY: the signing key's ML-DSA-87 twin, pinned beside it
        return 'agent keys'
    if name == sshcerts.CA_KEY:
        return 'SSH CA key'
    if name in (deploy.SIGNING_KEY, deploy.PQ_KEY):
        return 'deploy signing key'
    nebula_keys = set()
    for ca, rec in (overlaykeys.cas(conn) or {}).items():
        nebula_keys.add(overlaykeys.key_name(ca))
        nebula_keys.add(overlaykeys.next_key_name(ca))
        if isinstance(rec, dict):
            if rec.get('key'):
                nebula_keys.add(rec['key'])
            if isinstance(rec.get('next'), dict) and rec['next'].get('key'):
                nebula_keys.add(rec['next']['key'])
    if name in nebula_keys:
        return 'Nebula CA keys'
    return None


def installed(conn) -> dict[str, list[str]]:
    """Fingerprint -> 'user@host' for every authorized_keys line the last scan of each host read. A key can be there with no binding that
    uses it (put there by hand, or for an account StorageForge does not log in as), and then a rotation does not reach it."""
    from . import authkeys
    out: dict[str, list[str]] = {}
    for h in authkeys.report(conn):
        for k in h['keys']:
            out.setdefault(k['fingerprint'], []).append(f'{k["user"]}@{h["host"]}')
    return out


def plan(db, conn) -> dict:
    seen = installed(conn)
    with Vault(db, conn).unlock() as v:
        hosts = key_hosts(v, conn)
        keys = []
        for k in v.list_keys():
            if k['name'].endswith('.rotating'):
                continue
            used = {f'{h["user"]}@{h["host"]}' for h in hosts.get(k['name'], [])}
            keys.append({'key': k['name'], 'fingerprint': k['fingerprint'], 'hosts': hosts.get(k['name'], []),
                         'elsewhere': sorted(set(seen.get(k['fingerprint'], [])) - used), 'managed': managed(conn, k['name'])})
        creds = len(v.list_credentials())
    return {'keys': keys,
            'sessions': conn.scalar('SELECT count(*) FROM web_sessions'),
            'invites': conn.scalar('SELECT count(*) FROM invites WHERE used_at IS NULL AND revoked_at IS NULL') + invites.open_count(conn),
            'device_credentials': creds,
            'manual': [{'what': w, 'how': h} for w, h in MANUAL]}


def apply(db, conn, actor: str, new_vault_secret: bytes | None = None, only: set | None = None, *,
          skip: set | None = None, check_fresh=None, on_rotated=None, keep_session: str | None = None) -> dict:
    """Do it. `only` limits the keys rotated to these names. A key no host uses is left alone and said so: deleting it is a person's choice."""
    from .vault import AuditLog, StepUpNeeded
    if new_vault_secret and len(new_vault_secret) < 32:       # before anything is rotated or ended, not after
        raise VaultError('the new vault secret needs 32 characters or more')
    out = plan(db, conn)
    skip_set = set(skip or ())
    selected = [k for k in out['keys'] if not only or k['key'] in only]
    rotated_names: list[str] = []
    with Vault(db, conn).unlock() as v:
        audit = AuditLog(db, conn, v.audit_key)
        results = []
        for idx, k in enumerate(selected):
            if k['key'] in skip_set:
                continue
            left = [f'it is also in authorized_keys of {", ".join(k["elsewhere"])}, where no binding uses it, so it is still there. '
                    f'Take it out by hand (its fingerprint is {k["fingerprint"]}), or bind it to those accounts and run this again'] if k['elsewhere'] else []
            if k['managed'] and not k['hosts']:
                results.append({'key': k['key'], 'hosts': [], 'ok': None, 'managed': k['managed'],
                                'steps': [f'The controller depends on it ({k["managed"]}): left alone, and not to be deleted. '
                                          f'To replace it, see "{k["managed"]}" under what to do by hand'] + left})
                continue
            if not k['hosts']:
                results.append({'key': k['key'], 'hosts': [], 'ok': None,
                                'steps': ['no binding uses it on a scanned host: left alone (delete it if it is not needed)'] + left})
                continue
            if check_fresh is not None and not check_fresh():
                remaining = [x['key'] for x in selected[idx:] if x['key'] not in skip_set and x['hosts']]
                ended = _end_other_sessions(conn, keep_session) if rotated_names else 0
                out.update({'results': results, 'partial': True, 'rotated': sorted(skip_set | set(rotated_names)),
                            'remaining': remaining, 'sessions_ended': ended, 'invites_revoked': 0, 'vault_rewrapped': None,
                            'message': 'Step-up expired partway through. Confirm again and press Rotate to finish.'})
                return out
            try:
                r = rotate_key(v, conn, k['key'], k['hosts'])
            except StepUpNeeded:
                if not rotated_names and not skip_set:
                    raise
                v.remove_key(NEXT.format(name=k['key']))
                remaining = [x['key'] for x in selected[idx:] if x['key'] not in skip_set and x['hosts']]
                ended = _end_other_sessions(conn, keep_session) if rotated_names else 0
                out.update({'results': results, 'partial': True, 'stepup': True,
                            'rotated': sorted(skip_set | set(rotated_names)), 'remaining': remaining,
                            'sessions_ended': ended, 'invites_revoked': 0, 'vault_rewrapped': None,
                            'message': 'Enclave step-up expired partway through. Confirm again and press Rotate to finish.'})
                return out
            r['steps'] += left
            audit.append(actor, 'rotate.key', 'ok' if r['ok'] else 'failed', None, r.get('fingerprint'),
                         {'key': k['key'], 'hosts': [p['host'] for p in k['hosts']], 'steps': r['steps'][-3:]})
            results.append(r)
            if r.get('ok'):
                rotated_names.append(k['key'])
                if on_rotated is not None:
                    on_rotated(k['key'], r)
        ended = conn.execute('DELETE FROM web_sessions').rowcount
        revoked = conn.execute('UPDATE invites SET revoked_at = :t WHERE used_at IS NULL AND revoked_at IS NULL', {'t': int(time.time())}).rowcount
        # and every account invite: a link is a bearer token for a new account. The locked accounts nobody used go with them
        people = invites.revoke_all(conn, authelia.folder())
        revoked += people['revoked']
        audit.append(actor, 'rotate.sessions', 'ok', None, None, {'ended': ended, 'invites_revoked': revoked, 'accounts_removed': people['removed']})
        rewrapped = None
        if new_vault_secret:
            rewrapped = v.rotate_secret(new_vault_secret)
            audit.append(actor, 'vault.rotate-secret', 'ok', None, None, {'rewrapped': rewrapped})
    out.update({'results': results, 'partial': False, 'rotated': sorted(skip_set | set(rotated_names)), 'remaining': [],
                'sessions_ended': ended, 'invites_revoked': revoked, 'vault_rewrapped': rewrapped})
    return out


def _end_other_sessions(conn, keep_session: str | None) -> int:
    if keep_session:
        from .users import _sid_hash
        return conn.execute('DELETE FROM web_sessions WHERE sid_hash != :h', {'h': _sid_hash(keep_session)}).rowcount
    return conn.execute('DELETE FROM web_sessions').rowcount
