"""The secret store (roadmap section 5): secrets StorageForge generates for plan steps, shown once, delivered to a host through the
signed runner's stdin, and rotated.

    make         a new value of a kind (password, token, hex, pin, wireguard) and length, sealed in the vault, inside the key
                 enclave when it is configured, with the policy it is bound by (a step, a host, a platform). The value is given back
                 this once, to show; nothing lists it again.
    a plan run   a step that names a vault secret (tailscale, netbird, cloudflared..., or a cloud-init template's password or file
                 through changes.SECRETS_OF) gets it on the runner's stdin in an apply,
                 after the signed request: released for that host and that step, so a policy that names others refuses it and the
                 enclave writes the release into the audit log. The script writes it to /run/storageforge/secrets/NAME (memory, mode
                 600), where the step reads it, as it reads what `vault send-secret` writes there.
                 A password a cloud-init template names is hashed here (sha512_crypt) and only its hash is sent, as .crypt.NAME.
    rotate       a new value, sent the same way to every host the secret was delivered to, into NAME.next; only when every host
                 has it is the vault row replaced and NAME.next moved over NAME. A host that does not take it leaves the old value in
                 place everywhere, as `rotate` leaves an SSH key when one host does not take the new one.
                 A backup job that holds the secret as a storage credential reads its own files, not /run: on its host a third
                 phase, reload-secrets, copies the committed value into them (jobs.reload_script). A repository key is never rotated.

What it never does: put a value on a command line, in a plan, a script, a playbook, an export, deploy_runs output, a log line or an
audit row. The tests search each of those for the value.

The rows are device_credentials rows with the username 'secret', as `vault secret-add` has stored them since 0.5.0: one store, one
sealing, one rewrap when the vault key rotates. Columns added in migration 063 say how a row was made; secret_deliveries says where it
went.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
import string
import time

from . import names
from .vault import NotReleased, StepUpNeeded, VaultError, VaultLocked, present_token, presented_token

NAME = names.SECRET                    # the one rule for a secret's name: the vault, plan steps, shares and vault send-secret
SECRET_DIR = '/run/storageforge/secrets'                 # where vault send-secret and sf_secrets_in put a secret on a host (as root)
USERNAME = 'secret'                     # what marks a row of device_credentials as a step's secret, since vault secret-add
MARK = 'SF-SECRETS 1'

# kind: (what it is made of, alphabet, default length, shortest, longest). wireguard is 32 random bytes in base64, as wg genkey
# prints a private key: its length is fixed.
WG_PSK = 'wireguard-psk'
_SYMBOLS = '-_.,:+=@%'                  # none that a shell, a URL, an INI or a YAML file would take for syntax: no quotes, $, #, \ or space
KINDS = {
    'password': ('letters, digits and - _ . , : + = @ %, at least one of each', string.ascii_letters + string.digits + _SYMBOLS, 24, 12, 128),
    'token': ('letters and digits', string.ascii_letters + string.digits, 40, 16, 256),
    'hex': ('0 to 9 and a to f', '0123456789abcdef', 64, 16, 256),
    'pin': ('digits', string.digits, 8, 6, 32),
    'wireguard': ('a WireGuard private key: 32 random bytes in base64', '', 44, 44, 44),
    # made only by the paths that give a peer or an SFNet pair its key (sfnetwork, tbadapters), so that rotate_plan knows it: a new value
    # in place would reach /run on the hosts and never wg, and the two ends of the tunnel would disagree
    WG_PSK: ('a WireGuard preshared key: 32 random bytes in base64, renewed as a new key, never rotated in place', '', 44, 44, 44),
}


class SecretError(ValueError):
    pass


def secret_ok(p: dict, say, field: str = 'secret') -> bool:
    """A plan step's check of its secret field: says crit and returns False when p[field] is not a name the vault holds and the plan
    delivers (NAME), so a step does not pass the check and then find nothing on the host."""
    if NAME.fullmatch(str(p.get(field) or '')):
        return True
    say('crit', f'{p.get(field) or ""} is not a secret name: letters, digits, . _ and -, starting with a letter or digit, up to 64')
    return False


def kinds() -> list[dict]:
    """The kinds a person can make a secret of: a preshared key is made only with its peer or pair."""
    return [{'kind': k, 'made_of': v[0], 'length': v[2], 'min': v[3], 'max': v[4]} for k, v in KINDS.items() if k != WG_PSK]


def length_of(kind: str, length) -> int:
    if kind not in KINDS:
        raise SecretError(f'kind is one of {", ".join(k["kind"] for k in kinds())}')
    _, _, default, lo, hi = KINDS[kind]
    if length in (None, ''):
        return default
    try:
        n = int(length)
    except (TypeError, ValueError):
        raise SecretError('the length is a whole number') from None
    if not lo <= n <= hi:
        raise SecretError(f'a {kind} is {lo} characters long' if lo == hi else f'a {kind} is {lo} to {hi} characters long')
    return n


def generate(kind: str, length=None) -> str:
    """A new value from the operating system's random source. A password has a lower-case and an upper-case letter, a digit and a
    symbol: values without are drawn again, so each value that has them is as likely as any other."""
    n = length_of(kind, length)
    if kind in ('wireguard', WG_PSK):
        return base64.b64encode(secrets.token_bytes(32)).decode()
    alphabet = KINDS[kind][1]
    while True:
        value = ''.join(secrets.choice(alphabet) for _ in range(n))
        if kind != 'password' or all(any(c in group for c in value) for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits, _SYMBOLS)):
            return value


# ── the store ────────────────────────────────────────────────────────
def _row(conn, name: str) -> dict | None:
    d = conn.one("""SELECT name, created_at, value_rotated_at, policy_json AS policy, secret_kind AS kind, secret_length AS length,
                           secret_origin AS origin, rotated_at AS rewrapped_at
                    FROM device_credentials WHERE name = :n AND username = :u""", {'n': name, 'u': USERNAME})
    return d | {'policy': json.loads(d['policy']) if d['policy'] else None, 'origin': d['origin'] or ('generated' if d['kind'] else 'given')} if d else None


def meta(conn, name: str) -> dict | None:
    """How a step's secret was made, and its policy. Never its value."""
    return _row(conn, name)


def made_of(row: dict | None) -> dict:
    """What store_credential keeps beside a value, to keep it when the row is sealed again (a policy change, a rotation)."""
    row = row or {}
    return {'kind': row.get('kind'), 'length': row.get('length'), 'origin': row.get('origin') or 'given', 'created_at': row.get('created_at'),
            'rotated_at': row.get('value_rotated_at')}


def listing(conn) -> list[dict]:
    """Every step's secret with where it went. No value: there is none to give."""
    went: dict[str, list] = {}
    for name, host, step, how, first, last in conn.all('SELECT name, host, step, how, first_at, last_at FROM secret_deliveries ORDER BY name, host'):
        went.setdefault(name, []).append({'host': host, 'step': step, 'how': how, 'first_at': first, 'last_at': last})
    out = []
    for (name,) in conn.all('SELECT name FROM device_credentials WHERE username = :u ORDER BY name', {'u': USERNAME}):
        row = _row(conn, name)
        out.append({**row, 'delivered': went.get(name, [])})
    return out


def make(v, conn, name: str, kind: str, length=None, policy: dict | None = None, internal: bool = False) -> tuple[dict, str]:
    """A new secret: (what is stored about it, the value). The value goes back to whoever asked, once, and is not kept anywhere
    but the vault. A name in use is refused: an existing secret changes by rotation, which knows where it was sent. internal: the
    caller is one of the paths that give a peer or a pair its preshared key, the only ones that may make a WG_PSK."""
    if not NAME.fullmatch(name or ''):
        raise SecretError('a secret name is letters, digits, dot, dash and underscore, up to 64, starting with a letter or digit')
    if kind == WG_PSK and not internal:
        # one made here would be held to a peer that does not exist: never rotated, never given a new value
        raise SecretError(f'a WireGuard preshared key is made with its peer (Toolbox, WireGuard, Add a peer, or WinBox, New WireGuard Peer for a device) '
                          f'or its storage network pair, not on its own: kind is one of {", ".join(k["kind"] for k in kinds())}')
    n = length_of(kind, length)
    if conn.scalar('SELECT COUNT(*) FROM device_credentials WHERE name = :n', {'n': name}):
        raise SecretError(f'there is already a secret or device credential named {name}: rotate it, or remove it first')
    value = generate(kind, n)
    v.store_credential(name, USERNAME, value, policy=policy, made={'kind': kind, 'length': n, 'origin': 'generated'})
    return _row(conn, name), value


KEEP = object()                         # put_given's policy when none is named: the one the secret has
_HELD = {'secret': 'a secret for plan steps', 'api': 'the token of an API connection', 'device': 'a device credential'}


def held_as(conn, name: str) -> str | None:
    """What kind of credential holds a name in the vault: 'secret' (a plan step's), 'api' (the token of an API connection, or the
    one staged while it rotates), 'device' (a login for a network device), or None when the name is free. The three share one
    table and one name space, and Vault.store_credential replaces whatever row has the name: a writer asks here first. A device
    login whose user really is called 'secret' reads as a step's secret, as it does everywhere else."""
    rows = conn.all('SELECT username FROM device_credentials WHERE name = :n', {'n': name})
    if not rows:
        return None
    if conn.scalar('SELECT COUNT(*) FROM platform_connections WHERE secret_name = :n OR secret_name || :x = :n', {'n': name, 'x': '.next'}):
        return 'api'
    return 'secret' if rows[0][0] == USERNAME else 'device'


def free_for(conn, name: str, kind: str) -> None:
    """Refuses a name that a credential of another kind holds: storing under it would replace that one without a word."""
    held = held_as(conn, name)
    if held not in (None, kind):
        raise SecretError(f'{name} is {_HELD[held]}, which storing {_HELD[kind]} of that name would replace: remove it first, or use another name')


def removable_as(conn, name: str, kind: str) -> None:
    """Refuses to remove, as KIND, a name that a credential of another kind holds: its own page removes it with what goes with it."""
    held = held_as(conn, name)
    if held not in (None, kind):
        raise SecretError(f'{name} is {_HELD[held]}, not {_HELD[kind]}: remove it under Keys')


MAX_LINES, MAX_BYTES = 32, 4096          # a given secret of several lines (vault secret-add --lines): rclone config lines, a Drive token
LINES = 'lines'                         # the kind a given secret is stored with when it has several lines, so its rotation can ask for them again


def given_value(text: str, lines: bool = False) -> str:
    """A value a person gave, as it is stored: one line, up to 4096 characters, or with lines, up to 32 lines and 4096 bytes, such as
    the rclone config lines of a Drive remote. Blanks around it and Windows line ends go; a NUL is refused. Delivery takes any of
    these as they are, since the payload is base64."""
    text = (text or '').replace('\r\n', '\n')
    text = '\n'.join(line.rstrip('\r') for line in text.split('\n')).strip() if lines else text.strip()
    if '\0' in text:
        raise SecretError('a secret cannot contain a NUL character')
    if not lines:
        if not text or '\n' in text or len(text) > MAX_BYTES:
            raise SecretError('give the secret on stdin, as one line (or as several with --lines)')
        return text
    if not text or text.count('\n') >= MAX_LINES or len(text.encode()) > MAX_BYTES:
        raise SecretError(f'give the secret on stdin, as up to {MAX_LINES} lines and {MAX_BYTES} bytes, with no NUL')
    return text


def put_given(v, conn, name: str, value: str, policy=KEEP) -> dict:
    """A value someone has (an auth key, a token) stored as the secret NAME. A secret of that name is replaced, under the policy
    named here or, with none named, the one it had; a credential of another kind is not. The new row says the value was given and,
    when it replaced one, when. The value is held to given_value's rule: one line, or up to 32 lines and 4096 bytes; vault
    secret-add asks for one line unless --lines says otherwise. A WireGuard preshared key is not replaced (wg_psk_why): the value
    would change in the vault and never in wg, and the row would lose the mark that keeps the rotation away from it."""
    if not NAME.fullmatch(name or ''):
        raise SecretError('a secret name is letters, digits, dot, dash and underscore, up to 64, starting with a letter or digit')
    value = given_value(value, lines='\n' in (value or '').strip())
    free_for(conn, name, 'secret')
    row = _row(conn, name)
    psk = wg_psk_why(row, conn) if row else None
    if psk:
        raise SecretError(psk)
    made = {'origin': 'given', 'created_at': row['created_at'], 'rotated_at': int(time.time())} if row else {'origin': 'given'}
    made['kind'] = LINES if '\n' in value else None
    v.store_credential(name, USERNAME, value, policy=(row or {}).get('policy') if policy is KEEP else policy, made=made)
    return _row(conn, name)


def set_policy(v, conn, name: str, policy: dict | None) -> dict:
    """What a stored credential may be released for, changed: None takes the policy off. The policy is sealed with the value (the
    associated data), so changing it means sealing the value again: it is released once, under the policy it has, for what that
    policy names, and stored under the new one. A step's secret keeps how and when it was made and last rotated. With the key enclave
    that release is written up like any other, and a sensitive secret takes a step-up. Returns {'name', 'policy'}."""
    rows = conn.all('SELECT policy_json FROM device_credentials WHERE name = :n', {'n': name})
    if not rows:
        raise LookupError(f'no secret named {name}')
    said = json.loads(rows[0][0]) if rows[0][0] else {}
    got = v.credential(name, host=(said.get('hosts') or [None])[0], step=(said.get('steps') or ['secret-policy'])[0],
                       platform=(said.get('platforms') or [None])[0])
    try:
        v.store_credential(name, got['username'], got['password'], got.get('enable'), policy=policy,
                           made=made_of(meta(conn, name)) if got['username'] == USERNAME else None)
    finally:
        got = None
    return {'name': name, 'policy': policy}


def remove(conn, name: str) -> int:
    """The secret and the record of where it went, and of where it was proved installed (secret_installs): proof of a key that is gone
    proves nothing. Copies already on hosts stay until they reboot (/run is memory) or a step removes them."""
    if not _row(conn, name):
        return 0
    removable_as(conn, name, 'secret')      # an API token whose user is called 'secret' looks like one by its row alone
    with conn.tx():
        conn.execute('DELETE FROM secret_deliveries WHERE name = :n', {'n': name})
        conn.execute('DELETE FROM secret_installs WHERE name = :n', {'n': name})
        conn.execute('DELETE FROM settings WHERE key = :k', {'k': FILES_KEY + name})
        n = conn.execute('DELETE FROM device_credentials WHERE name = :n AND username = :u', {'n': name, 'u': USERNAME}).rowcount
    return n


def _storage_credential(conn, host: str, name: str, how: str) -> bool:
    """name goes to a backup job on host as a storage credential, and no backup job there takes it as its repository key. A plan's
    apply says so by delivering it as a file (how plan); vault send-secret needs a deployed job there that holds it."""
    from . import jobs
    if how not in ('plan', 'send-secret') or (how == 'send-secret' and not jobs.credential_jobs(conn, host, name)):
        return False
    for (spec,) in conn.all("SELECT spec_json FROM jobs WHERE method = 'backup' AND runner_host = :h AND removed_at IS NULL", {'h': host}):
        if ((json.loads(spec or '{}').get('backup') or {}).get('key_secret')) == name:
            return False
    return True


def delivered(conn, name: str, host: str, step: str, how: str) -> None:
    """One row per secret and host. A repository key stays recorded as one whatever later goes there under the same name (another
    step's plan, a cloud-init password's hash, vault send-secret), and send-secret for a restore test or a backup step records one,
    so rotate_plan never takes it for a value it may replace. A backup job's storage credential is not a repository key: send-secret
    of one records it as sent, and its plan delivery replaces a repository key's record that send-secret wrote before the job held it.
    A release for one run of a backup job whose key is released at each run (run-repokey, run) is recorded at most once per host and
    day, so the table does not grow with every backup, and never in place of a record of another kind, save the storage credential's
    plan record a job deployed with its key on the host left, once no such job on that host holds the secret any more."""
    now = int(time.time())
    if how in RUN_HOWS:         # released for one run of a backup job whose key is never kept on the host (BK-09)
        old = conn.one('SELECT step, how, last_at FROM secret_deliveries WHERE name = :n AND host = :h', {'n': name, 'h': host})
        if old and old['how'] not in RUN_HOWS:
            from . import jobs
            if not (how == 'run' and old['how'] == 'plan' and (old['step'] or '') == 'backup'
                    and not jobs.credential_jobs(conn, host, name)):
                return          # never in place of another delivery's record
        elif old and now - (old['last_at'] or 0) < 86400:
            return              # at most once per host and day
        if old:
            conn.execute('UPDATE secret_deliveries SET step = :s, how = :w, last_at = :t WHERE name = :n AND host = :h',
                         {'n': name, 'h': host, 's': step or '', 'w': how, 't': now})
        else:
            conn.execute('INSERT INTO secret_deliveries (name, host, step, how, first_at, last_at) VALUES (:n, :h, :s, :w, :t, :t)',
                         {'n': name, 'h': host, 's': step or '', 'w': how, 't': now})
        return
    cred = step == 'backup' and _storage_credential(conn, host, name, how)
    if how == 'send-secret' and step in REPOKEY_STEPS + ('backup',) and not cred:
        how = 'plan-repokey'
    with conn.tx():
        old = conn.one('SELECT step, how FROM secret_deliveries WHERE name = :n AND host = :h', {'n': name, 'h': host})
        if old:
            if (old['how'] == 'plan-repokey' and not (cred and old['step'] == 'backup')) or (old['how'] == 'plan' and old['step'] in REPOKEY_STEPS):
                step, how = old['step'], 'plan-repokey'
            conn.execute('UPDATE secret_deliveries SET step = :s, how = :w, last_at = :t WHERE name = :n AND host = :h',
                         {'n': name, 'h': host, 's': step or '', 'w': how, 't': now})
        else:
            conn.execute('INSERT INTO secret_deliveries (name, host, step, how, first_at, last_at) VALUES (:n, :h, :s, :w, :t, :t)',
                         {'n': name, 'h': host, 's': step or '', 'w': how, 't': now})


# ── delivery to a plan step, on the runner's stdin ───────────────────
def secret_fields(spec: dict) -> list[str]:
    """The fields of a step type that name a vault secret: kind 'secret', or the field called secret that the tailscale, netbird,
    ziti, cloudflared and newt steps have."""
    return [f['name'] for f in spec.get('fields', []) if f.get('kind') == 'secret' or (f['name'] == 'secret' and f.get('kind') == 'name')]


# Step kinds whose secret is a backup repository's key: the step copies it into a file of its own, and the password the repository
# accepts is changed only with the backup tool, so a rotation must not give the vault a new value (rotate_plan, REPOKEY).
REPOKEY_STEPS = ('restore-test',)
RUN_HOWS = ('run-repokey', 'run')       # released for one run of a backup job whose key never stays on its host (BK-09)


def plan_secrets(conn, plan: dict) -> dict[str, list[tuple[str, str, str]]]:
    """host name -> [(secret, step kind, how)] that the plan's apply delivers. how is 'file' for a secret delivered as itself (a step's
    secret field, a cloud-init template's file), 'repokey' for a repository key, delivered as itself too (REPOKEY_STEPS), and 'pwhash'
    for a password a cloud-init template names, delivered as its hash only:
    those come from changes.SECRETS_OF, which reads a step's pinned template. A step that leaves (state absent) needs no secret."""
    from . import changes
    from .moves import find_host, hosts
    hs, out = hosts(conn), {}
    tasks = changes.normalize(plan)['tasks']
    made = {((find_host(hs, t['host']) or {}).get('name') or t['host'], name)        # written on the host by a step of this plan itself
            for t in tasks if t['type'] in changes.MAKES_SECRET for name in changes.MAKES_SECRET[t['type']](t)}
    for t in tasks:
        spec = changes.TYPES.get(t['type']) or {}
        if t['params'].get('state') == 'absent':
            continue
        wants = [(str(t['params'].get(field) or ''), 'repokey' if t['type'] in REPOKEY_STEPS else 'file') for field in secret_fields(spec)]
        if t['type'] in changes.SECRETS_OF:
            wants += changes.SECRETS_OF[t['type']](conn, t)
        for name, how in wants:
            if not NAME.fullmatch(name):
                continue
            h = find_host(hs, t['host'])
            if (h['name'] if h else t['host'], name) in made:
                continue
            want = (name, t['type'], how)
            got = out.setdefault(h['name'] if h else t['host'], [])
            if want not in got:
                got.append(want)
    return out


CRYPT64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
# the order sha512-crypt writes its 64 bytes in, three at a time: Drepper's "Unix crypt using SHA-256 and SHA-512"
_CRYPT_ORDER = [(i, (i + 21) % 63, (i + 42) % 63) for i in (0, 22, 44, 3, 25, 47, 6, 28, 50, 9, 31, 53, 12, 34, 56, 15, 37, 59, 18, 40, 62)]


def sha512_crypt(key: str, setting: str | None = None) -> str:
    """key hashed as glibc's crypt does for $6$ (sha512-crypt), which cloud-init's hashed_passwd and /etc/shadow take. setting is
    $6$SALT or $6$rounds=N$SALT; none gives a fresh salt of 16 characters and the default 5000 rounds, which is what the slot filler
    on the host accepts. Python has no crypt module from 3.13 and no dependency offers it, so it is written here, and tested against
    the specification's vectors and openssl. A password a template names is hashed here and only the hash leaves the controller."""
    import hashlib
    if setting is None:
        setting = '$6$' + ''.join(secrets.choice(CRYPT64) for _ in range(16))
    m = re.fullmatch(r'\$6\$(?:rounds=(\d{1,9})\$)?([^$]*)', setting)
    if not m:
        raise ValueError('a sha512-crypt setting is $6$SALT or $6$rounds=N$SALT')
    custom = m[1] is not None
    rounds = min(max(int(m[1]), 1000), 999_999_999) if custom else 5000
    salt, k = m[2][:16].encode(), key.encode()

    def repeat(digest: bytes, n: int) -> bytes:
        return (digest * (n // 64 + 1))[:n]
    b = hashlib.sha512(k + salt + k).digest()
    a = hashlib.sha512(k + salt + repeat(b, len(k)))
    n = len(k)
    while n:
        a.update(b if n & 1 else k)
        n >>= 1
    da = a.digest()
    p = repeat(hashlib.sha512(k * len(k)).digest(), len(k))
    s = repeat(hashlib.sha512(salt * (16 + da[0])).digest(), len(salt))
    for i in range(rounds):
        c = hashlib.sha512(p if i & 1 else da)
        if i % 3:
            c.update(s)
        if i % 7:
            c.update(p)
        c.update(da if i & 1 else p)
        da = c.digest()
    out = []
    for x, y, z in _CRYPT_ORDER:
        w = (da[x] << 16) | (da[y] << 8) | da[z]
        out += [CRYPT64[(w >> (6 * j)) & 63] for j in range(4)]
    out += [CRYPT64[(da[63] >> (6 * j)) & 63] for j in range(2)]
    return f'$6${f"rounds={rounds}$" if custom else ""}{salt.decode()}${"".join(out)}'


def _why(exc: Exception) -> str:
    text = ('its policy does not name this host or step' if isinstance(exc, NotReleased) else
            'it is marked sensitive and takes a step-up' if isinstance(exc, StepUpNeeded) else
            'the vault is locked' if isinstance(exc, VaultLocked) else str(exc))
    return re.sub(r'[^A-Za-z0-9 ,.:()-]', '', text)[:160] or 'refused'


def payload(pairs) -> bytes:
    """What the script reads on stdin: the mark, NAME BASE64 per secret, END. A refusal is a REFUSED line with why, to show in the run."""
    lines = [MARK]
    for name, value in pairs:
        lines.append(f'REFUSED {name} {value.why}' if isinstance(value, Refused) else f'{name} ' + base64.b64encode((value + '\n').encode()).decode())
    return ('\n'.join(lines) + '\nEND\n').encode()


class Refused:
    def __init__(self, why: str):
        self.why = why


def stream(db, host: str, wants: list[tuple], token: str | None = None, files: dict | None = None):
    """deploy.run's data for one host: a generator, so nothing is released until the run starts and the signed request has gone
    first. wants: (secret, step) or (secret, step, how), how 'file' when not given. Each secret is released once for this host and its
    step, which the enclave checks against the secret's policy and writes up. 'file' sends the value as itself under its name, and so
    does 'repokey', which is recorded as plan-repokey so that rotate_plan leaves it alone, and so do 'run-repokey' and 'run', a backup
    job's key and credentials released for one run (BK-09), recorded as such at most once a day;
    'pwhash' hashes it here with sha512-crypt and a fresh salt and sends only the hash, under .crypt.NAME, so the cleartext of a
    password a cloud-init template names never leaves the controller unless the same name is also wanted as a file.
    files: {secret: [destination]} of the plan's secret-file steps on this host, recorded once the secret is released for them."""
    from .vault import Vault
    order: list[tuple[str, str]] = []
    hows: dict[tuple[str, str], set] = {}
    for w in wants:
        name, step, how = (*w, 'file')[:3]
        if (name, step) not in hows:
            order.append((name, step))
        hows.setdefault((name, step), set()).add(how)

    def gen():
        present_token(token)
        conn = db.connect()
        pairs = []
        try:
            try:
                v = Vault(db, conn).unlock()
            except VaultError as exc:
                pairs = [(name, Refused(_why(exc))) for name, _ in order]
            else:
                with v:
                    for name, step in order:
                        try:
                            value = v.credential(name, host=host, step=step)['password']
                        except VaultError as exc:
                            pairs.append((name, Refused(_why(exc))))
                            continue
                        how = hows[(name, step)]
                        if how & {'file', 'repokey', 'run-repokey', 'run'}:
                            pairs.append((name, value))
                        if 'pwhash' in how:
                            pairs.append(('.crypt.' + name, sha512_crypt(value)))
                        value = None
                        delivered(conn, name, host, step, 'plan-repokey' if 'repokey' in how else 'plan' if 'file' in how else
                                  'run-repokey' if 'run-repokey' in how else 'run' if 'run' in how else 'plan-hash')
                        if step == 'secret-file' and (files or {}).get(name):
                            _record_files(conn, name, host, [d for d in files[name] if d['state'] == 'present'])
            data = payload(pairs)
            pairs.clear()
            yield data
        finally:
            conn.close()
            present_token(None)
    return gen()


def items_data(db, conn, plan: dict, mode: str) -> dict[str, dict]:
    """host -> {'data': ...} for changes.deploy_items: an apply carries the secrets its steps name, a report carries none. The
    files its secret-file steps write are recorded with each release (stream), and a step that removes one is forgotten here."""
    if mode != 'apply':
        return {}
    token = presented_token()
    files = secret_files(conn, plan)
    for h, by_name in files.items():
        for name, dests in by_name.items():
            gone = [d for d in dests if d['state'] == 'absent']
            if gone:
                _record_files(conn, name, h, gone)
    return {h: {'data': stream(db, h, wants, token, files.get(h))} for h, wants in plan_secrets(conn, plan).items()}


# ── the files a secret-file step copied a secret to ──────────────────
# A secret-file step (steps_secretfile.py) copies /run/storageforge/secrets/NAME to a file a service reads. A rotation replaces the
# copy under /run, so it has to replace that file too, or the service reads the old value until the plan is applied again. Where each
# went is kept in settings under FILES_KEY + NAME as {host: [{path, owner, group, mode}]}: written at the release of an apply that has
# the step, a path dropped by an apply whose step removes it, and the whole entry by removing the secret.
FILES_KEY = 'secret_files:'
_PATH = re.compile(r'/[^\0\n\t]{1,4095}')
_ACCOUNT = re.compile(r'([A-Za-z_][A-Za-z0-9_.-]{0,31}|[0-9]{1,10})')
_MODE = re.compile(r'0?[0-7]{3}')


def _dest_ok(d: dict) -> bool:
    """A destination as the step's check takes it: an absolute path written out in full, an account or a uid, three octal digits."""
    import posixpath
    path = d.get('path') or ''
    return bool(_PATH.fullmatch(path) and posixpath.normpath(path) == path and not path.startswith('/run/storageforge/')
                and _ACCOUNT.fullmatch(d.get('owner') or '') and (not d.get('group') or _ACCOUNT.fullmatch(d['group'])) and _MODE.fullmatch(d.get('mode') or ''))


def secret_files(conn, plan: dict) -> dict[str, dict[str, list[dict]]]:
    """host -> {secret: [{'path', 'owner', 'group', 'mode', 'state'}]} for the secret-file steps of a plan, as the step fills its defaults."""
    from . import changes
    from .moves import find_host, hosts
    hs, out = hosts(conn), {}
    for t in changes.normalize(plan)['tasks']:
        p = t['params']
        if t['type'] != 'secret-file' or not NAME.fullmatch(str(p.get('secret') or '')):
            continue
        d = {'path': str(p.get('path') or ''), 'owner': str(p.get('owner') or 'root'), 'group': str(p.get('group') or ''),
             'mode': str(p.get('mode') or '0600'), 'state': 'absent' if p.get('state') == 'absent' else 'present'}
        if _dest_ok(d):
            h = find_host(hs, t['host'])
            out.setdefault(h['name'] if h else t['host'], {}).setdefault(p['secret'], []).append(d)
    return out


def files_of(conn, name: str) -> dict[str, list[dict]]:
    """host -> [{'path', 'owner', 'group', 'mode'}]: where secret-file steps copied this secret."""
    v = conn.scalar('SELECT value_json FROM settings WHERE key = :k', {'k': FILES_KEY + name})
    return json.loads(v) if v else {}


def _record_files(conn, name: str, host: str, dests: list[dict]) -> None:
    from . import alerts
    with conn.tx():
        have = files_of(conn, name)
        kept = {d['path']: d for d in have.get(host, [])}
        for d in dests:
            if d['state'] == 'absent':
                kept.pop(d['path'], None)
            else:
                kept[d['path']] = {k: d[k] for k in ('path', 'owner', 'group', 'mode')}
        if kept:
            have[host] = sorted(kept.values(), key=lambda d: d['path'])
        else:
            have.pop(host, None)
        if have:
            alerts.set_setting(conn, FILES_KEY + name, have, 'secretstore')
        else:
            conn.execute('DELETE FROM settings WHERE key = :k', {'k': FILES_KEY + name})


# Read before the first step of a plan script, in an apply that a signed run started with --secrets-stdin: a downloaded script never
# reads its stdin (run as curl | bash, that is the script itself), and finds the secret files vault send-secret wrote. Each value goes from stdin through base64 into a file under umask 077:
# printf is a shell builtin and base64 reads a pipe, so the value is on no command line, and nothing here prints it.
# No apostrophes: the script text is checked for values that could end a quoted word.
BASH = r"""
sf_secrets_in() { local line name b64 part d=/run/storageforge/secrets n=0
  ((EUID != 0)) && d=${SF_SECRET_DIR:-$d}
  [[ -t 0 ]] && return 0
  IFS= read -r -t 10 line || return 0
  [[ $line == "SF-SECRETS 1" ]] || return 0
  (umask 077; mkdir -p "$d") && chmod 700 "$d" || { conflict "could not make $d for the secrets this plan needs"; return 0; }
  while IFS=" " read -r -t 10 name b64; do
    [[ $name == END ]] && break
    if [[ $name == REFUSED ]]; then conflict "StorageForge did not release the secret ${b64%% *} for this host: ${b64#* }"; continue; fi
    if [[ ! $name =~ ^(\.crypt\.)?[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ || ! $b64 =~ ^[A-Za-z0-9+/]+=*$ ]]; then
      conflict "a secret on stdin was not in the expected form: skipped"; continue
    fi
    part=$(mktemp "$d/.sf-secret-part.XXXXXXXX") || { conflict "could not stage the secret $name in $d"; continue; }
    if (set -o pipefail; printf "%s\n" "$b64" | base64 -d >"$part") && mv -fT -- "$part" "$d/$name"; then n=$((n + 1))
    else rm -f -- "$part"; conflict "could not write the secret $name in $d"; fi
  done
  b64=
  ((n)) && info "$n secret(s) from StorageForge written to $d (mode 600, in memory: gone at reboot)"
  return 0
}
((APPLY && ${SECRETS_STDIN:-0})) && sf_secrets_in
"""


# ── rotation ─────────────────────────────────────────────────────────
# One signed run per host and phase. stage: the new value from stdin into NAME.next, only where NAME is (a step that removed it after
# use, as tailscale does, has nothing to replace), or with held where a backup job holds it as a storage credential (its deploy removed
# NAME once the job had it; the reload-secrets phase takes it from there, jobs.reload_script). commit: NAME.next over NAME. discard:
# NAME.next removed. send: the value from stdin into NAME whether or not it was there (send, from the web, as vault send-secret does).
# Each file written goes through a part file and a rename under umask 077, so a reader sees the old value or the new one.
# After name, phase and held come the files secret-file steps copied NAME to, four words each (path owner group mode): stage writes
# PATH.sf-next beside each with that owner and mode, commit moves it over PATH, discard removes it. A file that is gone is said, not made.
ROTATE_SCRIPT = r"""#!/bin/bash
# Written by StorageForge: one phase of a secret rotation, or a secret sent. The value comes on stdin; it is on no command line and in no output.
set -euo pipefail
name=${1:-} phase=${2:-} held=${3:-} d=/run/storageforge/secrets
shift "$(($# < 3 ? $# : 3))"
dests=("$@")
((EUID != 0)) && d=${SF_SECRET_DIR:-$d}
[[ $name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || { echo "not a secret name"; exit 2; }
f=$d/$name
account_re="^([A-Za-z_][A-Za-z0-9_.-]{0,31}|[0-9]{1,10})$"
stage_files() { local i p o g m
  for ((i = 0; i + 3 < ${#dests[@]}; i += 4)); do
    p=${dests[i]} o=${dests[i + 1]} g=${dests[i + 2]} m=${dests[i + 3]}
    if [[ $p != /* || $p == */../* || ! $o =~ $account_re || ( -n $g && ! $g =~ $account_re ) || ! $m =~ ^0?[0-7]{3}$ ]]; then
      echo "not a file, owner and mode a secret-file step writes, so left as it is:"; echo "SF-FILE skipped $p"; continue
    fi
    if [[ ! -f $p ]]; then echo "SF-FILE gone $p"; continue; fi
    [[ -n $g ]] || g=$(id -gn "$o" 2>/dev/null || { [[ $o =~ ^[0-9]+$ ]] && echo "$o" || echo root; })
    if (umask 077; printf "%s\n" "$b64" | base64 -d >"$p.sf-next") && chmod "$m" "$p.sf-next" && chown "$o:$g" "$p.sf-next"; then echo "SF-FILE staged $p"
    else rm -f -- "$p.sf-next"; echo "could not stage the new value beside $p"; return 1; fi
  done
}
drop_files() { local i; for ((i = 0; i + 3 < ${#dests[@]}; i += 4)); do rm -f -- "${dests[i]}.sf-next"; done; }
take() { IFS= read -r line || { echo "nothing on stdin"; exit 1; }
  [[ $line == "SF-SECRETS 1" ]] || { echo "stdin is not a secret from StorageForge"; exit 1; }
  IFS=" " read -r got b64 || { echo "no secret on stdin"; exit 1; }
  [[ $got == "$name" && $b64 =~ ^[A-Za-z0-9+/]+=*$ ]] || { echo "the secret on stdin is not $name"; exit 1; }
}
case $phase in
  send)
    take
    (umask 077; mkdir -p "$d") && chmod 700 "$d"
    part=$(umask 077; mktemp "$d/.sf-secret-part.XXXXXXXX")
    if (umask 077; printf "%s\n" "$b64" | base64 -d >"$part") && mv -fT -- "$part" "$f"; then b64=; echo "SF-SECRET sent: $f holds it (mode 600, in memory: gone at reboot)"
    else b64=; rm -f -- "$part"; echo "could not write $f"; exit 1; fi ;;
  stage)
    take
    if [[ ! -e $f && $held != held ]] && ((${#dests[@]} == 0)); then b64=; echo "SF-SECRET absent: $f is not on this host, so there is nothing to replace"; exit 0; fi
    was=files
    if [[ -e $f || $held == held ]]; then
      was=staged; [[ -e $f ]] || was=held
      (umask 077; mkdir -p "$d") && chmod 700 "$d"
      (umask 077; printf "%s\n" "$b64" | base64 -d >"$f.next")
    fi
    if ! stage_files; then b64=; rm -f -- "$f.next"; drop_files; exit 1; fi
    b64=
    case $was in
      held) echo "SF-SECRET held: the new value is in $f.next, for the backup jobs here that hold it" ;;
      staged) echo "SF-SECRET staged: the new value is in $f.next" ;;
      *) echo "SF-SECRET staged: $f is not on this host, and the files a secret-file step wrote have the new value beside them" ;;
    esac ;;
  commit)
    n=0
    if [[ -e $f.next ]]; then mv -f -- "$f.next" "$f"; n=1; fi
    for ((i = 0; i + 3 < ${#dests[@]}; i += 4)); do
      if [[ -e ${dests[i]}.sf-next ]]; then mv -f -- "${dests[i]}.sf-next" "${dests[i]}"; echo "SF-FILE switched ${dests[i]}"; n=$((n + 1)); fi
    done
    if ((n == 0)); then echo "SF-SECRET nothing staged"; exit 0; fi
    echo "SF-SECRET switched: the new value is in place" ;;
  discard)
    rm -f -- "$f.next"
    drop_files
    echo "SF-SECRET discarded" ;;
  *) echo "the phase is send, stage, commit or discard"; exit 2 ;;
esac
"""


HASH_ONLY = ('it holds only the hash of a cloud-init password, so nothing is sent: the old hash stays until reboot or the next apply, '
             'and vault send-secret brings the new value for a script run on its own')


RUN_ONLY = ('a backup job there has it released at each run and keeps nothing of it, so nothing is sent: its next run takes the new value '
            'from the vault')


REPOKEY = ('it is a backup repository\'s key, so nothing is sent and the vault keeps its value: a repository key is changed with its '
           'tool (restic key passwd, borg key change-passphrase, kopia repository change-password), not by a new value in the vault')


def rotate_plan(conn, name: str) -> dict:
    """What a rotation would do, changing nothing: the hosts it sends the new value to, and whether each can be reached by a signed run.
    A repository key (plan-repokey, or a restore test's key recorded as plan before that name existed) blocks the rotation: the
    repository keeps accepting only the old password, so a new vault value would open nothing. reloads: the backup jobs on that host
    that hold it as a storage credential, which the reload-secrets phase gives the new value (BK-07). files: the files secret-file
    steps copied it to on that host, which the rotation replaces beside /run (files_of)."""
    from . import deploy, jobs
    row = _row(conn, name)
    if not row:
        raise LookupError(f'no secret named {name}')
    copies = files_of(conn, name)
    hosts = []
    for d in conn.all('SELECT host, step, how, last_at FROM secret_deliveries WHERE name = :n ORDER BY host', {'n': name}):
        if d[2] in ('plan-repokey', 'run-repokey') or (d[2] == 'plan' and d[1] in REPOKEY_STEPS):
            hosts.append({'host': d[0], 'step': d[1], 'how': d[2], 'last_at': d[3], 'ready': True, 'sends': False, 'reloads': [], 'why': REPOKEY})
            continue
        if d[2] == 'plan-hash':    # a cloud-init template's password went there as its hash only: its cleartext never goes there
            hosts.append({'host': d[0], 'step': d[1], 'how': d[2], 'last_at': d[3], 'ready': True, 'sends': False, 'reloads': [], 'why': HASH_ONLY})
            continue
        if d[2] == 'run':          # a backup job takes it from the vault at each run: nothing of it stays there to replace
            hosts.append({'host': d[0], 'step': d[1], 'how': d[2], 'last_at': d[3], 'ready': True, 'sends': False, 'reloads': [], 'why': RUN_ONLY})
            continue
        try:
            ready = deploy.ready(conn, deploy.canonical(conn, d[0]))
        except Exception:
            ready = False
        hosts.append({'host': d[0], 'step': d[1], 'how': d[2], 'last_at': d[3], 'ready': bool(ready), 'sends': True,
                      'reloads': [s['id'] for s in jobs.credential_jobs(conn, d[0], name)], 'files': copies.get(d[0], []),
                      'why': '' if ready else f'{d[0]} is not set up for deploys, so a signed run cannot bring it the new value'})
    blocked = [h['why'] for h in hosts if not h['ready']] + [f'{h["host"]}: {h["why"]}' for h in hosts if h['why'] == REPOKEY]
    psk = wg_psk_why(row, conn)
    if psk:
        blocked.insert(0, psk)
    if row['origin'] != 'generated':
        note = 'a secret a person gave is rotated with a new value given the same way (vault secret-rotate NAME --given)'
    else:
        note = f'a new {row["kind"]} of {row["length"]} characters'
    return {'name': name, 'kind': row['kind'], 'origin': row['origin'], 'hosts': hosts, 'blocked': blocked, 'note': note}


def wg_psk_why(row: dict, conn=None) -> str | None:
    """Why a WireGuard preshared key is not rotated here, or None for any other secret. A rotation would give /run on each host
    a new value and never wg, so the ends of the tunnel would disagree the next time one is set again, and a device peer could
    never get it. One is made as kind wireguard-psk; one an earlier release made is kind wireguard, named sfnet-psk-* or wg-psk-*,
    and released only to the wg-peer step or the controller's link. With conn, a key made for a network device (WinBox, released
    to the device by its policy) is told the device's way to a new one, since there is no host to set it on."""
    steps = set(((row.get('policy') or {}).get('steps')) or [])
    legacy = (row.get('kind') == 'wireguard' and re.match(r'(sfnet|wg)-psk-', row['name']) is not None
              and bool(steps) and steps <= {'wg-peer', 'sfnet-link'})
    if row.get('kind') != WG_PSK and not legacy:
        return None
    if row['name'].startswith('sfnet-psk-') or 'sfnet-link' in steps:
        return ('a preshared key of a storage network pair is renewed, not rotated: use New preshared keys on the network page '
                '(POST /api/sfnet/psk), which makes a new key and stages both ends of the pair')
    if conn is not None and _for_device(conn, row):
        return ('a WireGuard peer\'s preshared key is renewed, not rotated: add the peer again in WinBox (Interfaces, WireGuard, New '
                'WireGuard Peer, preshared key generate), which makes a new key and shows it once for the peer, then apply the change to '
                'the device')
    return ('a WireGuard peer\'s preshared key is renewed, not rotated: add the peer again (Toolbox, WireGuard, Add a peer, or WinBox, '
            'New WireGuard Peer, wherever it was added), which makes a new key, sets it on the host and shows it once for the peer device')


def _for_device(conn, row: dict) -> bool:
    """The key is released to a network device: its policy names one, as POST /api/dsl/wg-psk makes it for a device, which that
    route looks up before a host of the same name."""
    from .vault import release_name
    hosts = set(((row.get('policy') or {}).get('hosts')) or [])
    return bool(hosts) and any(release_name(n) in hosts for (n,) in conn.all('SELECT name FROM network_devices'))


def _phase(db, host: str, name: str, phase: str, actor: str, data=None, held: bool = False, script: str | None = None,
           args: list | None = None, files: list | None = None) -> dict:
    """One signed run of ROTATE_SCRIPT (or script). files: the destinations of secret-file steps on this host (files_of), which
    stage, commit and discard handle beside NAME. Back come what the script said, and per file what became of it."""
    from . import deploy
    words = [w for d in files or [] for w in (d['path'], d['owner'], d['group'] or '', d['mode'])]
    args = args or [name, phase] + (['held' if held else ''] + words if words else ['held'] if held else [])
    res = deploy.run(db, host, script or ROTATE_SCRIPT, args, kind='secrets', ref=f'rotate {name}: {phase}', mode='apply', actor=actor, data=data, timeout=120)
    out = res.get('output') or ''
    said = next((line.split(':', 1)[0].split(' ', 1)[1] for line in out.splitlines() if line.startswith('SF-SECRET ')), '')
    seen: dict[str, list] = {}
    for line in out.splitlines():
        if line.startswith('SF-FILE '):
            what, _, path = line[8:].partition(' ')
            seen.setdefault(what, []).append(path)
    return {'ok': res['status'] in deploy.FINISHED and bool(said), 'said': said, 'run_id': res.get('run_id'), 'files': seen}


STEP = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')      # a step kind, as a policy names it


def ssh_write_command(name: str) -> str:
    """What `vault send-secret` runs over the operator's own ssh: the value on its stdin into SECRET_DIR/NAME, through a part file
    and a rename under umask 077, as the send phase of ROTATE_SCRIPT does in a signed run. sudo -n: the login needs sudo without a
    password, as deploys do. name: NAME already, so it is one word with nothing a shell reads."""
    if not NAME.fullmatch(name or ''):
        raise SecretError('not a secret name')
    d = SECRET_DIR
    return f"sudo -n sh -c 'umask 077; mkdir -p {d} && chmod 700 {d} && cat > {d}/{name}.part && mv -f {d}/{name}.part {d}/{name}'"


def send(db, conn, v, name: str, host: str, actor: str, step: str | None = None) -> dict:
    """The secret written to /run/storageforge/secrets/NAME on one host, as `vault send-secret` writes it, for a script run there on its
    own: through a signed run with the host's deploy key, so it needs a host set up for deploys and no operator login. It is
    released for that host and step (send-secret unless named), so a policy that names others refuses it before anything is sent,
    and travels on the runner's stdin, never on a command line. The delivery is recorded, so a rotation sends the next value there."""
    from . import deploy
    if not _row(conn, name):
        raise LookupError(f'no secret named {name}')
    step = step or 'send-secret'
    if not STEP.fullmatch(step):
        raise SecretError('a step is named by its kind, such as secret-file or tailscale')
    h = deploy.known(conn, host)
    if not h:
        raise LookupError(f'no host named {host!r}')
    if not deploy.ready(conn, h):
        raise SecretError(f'{h} is not set up for deploys, so a signed run cannot bring it the secret: set it up under Deploy, '
                          f'or send it over your own SSH with  storageforge-index vault send-secret {name} --host {h}')
    data = payload([(name, v.credential(name, host=h, step=step)['password'])])      # NotReleased: its policy names other hosts or steps
    got = _phase(db, h, name, 'send', actor, data)
    del data
    if got['ok'] and got['said'] == 'sent':
        delivered(conn, name, h, step, 'send-secret')
    return {'name': name, 'host': h, 'step': step, 'sent': got['ok'] and got['said'] == 'sent', 'run_id': got['run_id']}


def rotate(db, conn, v, name: str, actor: str, value: str | None = None, lines: bool = False) -> dict:
    """A new value for this secret, everywhere it went, or nowhere. Back comes what happened on each host and, when it rotated, the new
    value, once. value: a person's new value for a secret they gave, one line or, with lines, several (given_value); a generated one
    gets a new value made here. A secret that was given with several lines (kind LINES) takes a new value of one line only with
    lines said: a value whose line breaks were lost on the way (a one-line form field) would otherwise reach every host as one line."""
    plan = rotate_plan(conn, name)
    row = _row(conn, name)
    if plan['blocked']:
        return {**plan, 'rotated': False, 'why': '; '.join(plan['blocked'])}
    if row['origin'] == 'generated':
        if value is not None:
            raise SecretError('a generated secret gets its new value here: give none')
        new = generate(row['kind'], row['length'])
        made = {**made_of(row), 'rotated_at': int(time.time())}
    else:
        if not value:
            raise SecretError(plan['note'])
        new = given_value(value, lines=lines)
        if row['kind'] == LINES and not lines:
            raise SecretError(f'{name} was given with several lines, and this value is one line: give it with its lines '
                              '(--lines, or "several lines" on the page), which also takes one line when that is what it is now')
        made = {**made_of(row), 'kind': LINES if lines else None, 'rotated_at': int(time.time())}
    data = payload([(name, new)])
    staged, results = [], []
    files = {h['host']: h.get('files') or [] for h in plan['hosts']}
    for h in plan['hosts']:
        if not h['sends']:
            results.append({'host': h['host'], 'stage': 'released at each run, nothing sent' if h['how'] == 'run' else 'hash only, nothing sent',
                            'run_id': None})
            continue
        got = _phase(db, h['host'], name, 'stage', actor, data, held=bool(h.get('reloads')), files=h.get('files'))
        results.append({'host': h['host'], 'stage': got['said'] or 'failed', 'run_id': got['run_id'], **({'gone': got['files']['gone']} if got['files'].get('gone') else {})})
        if not got['ok']:
            for back in staged:                       # the host that failed cleaned up after itself, or never ran
                _phase(db, back, name, 'discard', actor, files=files.get(back))
            return {**plan, 'rotated': False, 'results': results,
                    'why': f'{h["host"]} did not take the new value: nothing changed, and the old value stays everywhere'}
        if got['said'] in ('staged', 'held'):
            staged.append(h['host'])
    del data
    try:
        v.store_credential(name, USERNAME, new, policy=row['policy'], made=made)
    except Exception:
        for back in staged:
            _phase(db, back, name, 'discard', actor, files=files.get(back))
        raise
    for r in results:
        if r['host'] in staged:
            got = _phase(db, r['host'], name, 'commit', actor, files=files.get(r['host']))
            r['commit'] = (got['said'] or 'failed') if got['ok'] else 'failed'
            if got['files'].get('switched'):
                r['files'] = got['files']['switched']
            if r['commit'] == 'switched':
                h = next(h for h in plan['hosts'] if h['host'] == r['host'])
                delivered(conn, name, r['host'], h['step'], 'rotate')
                if h.get('reloads'):     # the backup jobs there read their own files, not /run: the third phase (BK-07)
                    got = _reload(db, conn, r['host'], name, actor, drop=r['stage'] == 'held')
                    r['reload'] = (got['said'] or 'failed') if got['ok'] else 'failed'
    late = [r['host'] for r in results if r.get('commit') not in (None, 'switched')]
    unloaded = [r['host'] for r in results if r.get('reload') not in (None, 'reloaded')]
    why = ([f'the vault holds the new value; {", ".join(late)} still has the old one in place and the new one beside it: '
            'the next apply of a plan with this step delivers it'] if late else []) + \
          ([f'the backup jobs on {", ".join(unloaded)} still hold the old value in their own files: apply its Moves plan again, '
            'which brings them the new one'] if unloaded else [])
    return {**plan, 'rotated': True, 'results': results, 'value': new if row['origin'] == 'generated' else None, 'why': '; '.join(why)}


def _reload(db, conn, host: str, name: str, actor: str, drop: bool) -> dict:
    """The reload-secrets phase on one host: the committed value into the files of the backup jobs there that hold it (jobs.reload_script).
    drop: the rotation put the /run copy there, so it goes again once every job has it."""
    from . import jobs
    specs = jobs.credential_jobs(conn, host, name)
    if not specs:
        return {'ok': True, 'said': 'reloaded', 'run_id': None}
    return _phase(db, host, name, 'reload-secrets', actor, script=jobs.reload_script(specs, name),
                  args=[name, 'reload-secrets', 'drop' if drop else 'keep'])
