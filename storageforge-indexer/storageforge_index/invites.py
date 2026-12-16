"""Invites: people made in bulk, each with a one-time link (the setup wizard).

An invite is a locked account in the sign-in service's users file (authelia.py: an argon2id hash nobody holds) plus a row in `invites`
that holds the SHA-256 of a random token, never the token. The person opens /invite/<token>, sets a password, registers a second factor,
and the link is spent. Until the password is set the account cannot sign in; a new link for a person revokes the old one; invites are for
new accounts only.

    parse_rows(text)                  the pasted list as rows and per-line errors (name, email, role per line, or a CSV with that header)
    create(conn, where, rows, actor)  one account and one invite per row; a row that fails leaves nothing behind
    renew / revoke / listing          a new link, taking a link back, and the people with their state (never a token)
    check / set_password / finish     the link as the public page uses it: valid or not, the password (exactly one wins), the end
    signed_in                         the end, when the person signs in with two factors (server.py, at the start of a session)
    finished                          whether a link went all the way through

The role becomes a sign-in group as everywhere else (identity.groups_of_role). An account with no address gets <name>@invite.invalid: the
sign-in service mails its confirmation codes to the account's address, and the code receiver matches them to the person by it, so an
address belongs to one account only.
"""
from __future__ import annotations

import csv
import hashlib
import io
import os
import re
import secrets
import time

from . import authelia, identity

MAX_ROWS = 200
MIN_SECONDS, MAX_SECONDS = 3600, 30 * 86400          # a link lives 1 hour to 30 days
DEFAULT_DAYS = 7
INVALID_DOMAIN = 'invite.invalid'
EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+")
HEADER = ('name', 'email', 'role')


class InviteError(Exception):
    pass


class InviteWriteError(InviteError):
    """The link was good, but the sign-in service's users file could not be written: nothing changed, and the link still works."""


def _hash(token: str) -> str:
    return hashlib.sha256((token or '').encode()).hexdigest()


def url_path(token: str) -> str:
    return f'/invite/{token}'


def fragment(ca_fingerprint: str | None) -> str:
    """What a link carries after its '#': the web authority's fingerprint (#ca=<64 hex>), so the person can check the first visit,
    before their device trusts the server, against what their device shows (invite.js compares it with what the page is sent). A
    fragment never reaches the server or its logs. '' while there is no authority."""
    return f'#ca={ca_fingerprint.replace(":", "").lower()}' if ca_fingerprint else ''


def ca_fingerprint(env=None) -> str | None:
    """The fingerprint of the web authority the signer published (tlssigner.read_ca), None while there is none."""
    from . import tlssigner, webca
    env = os.environ if env is None else env
    ca = tlssigner.read_ca(env.get('STORAGEFORGE_TLSREQ_DIR') or tlssigner.TLSREQ_DIR)
    return webca.fingerprint(ca) if ca is not None else None


def full_url(token: str, env=None, ca: str | None = None) -> str | None:
    """https://<sign-in name>[:port]/invite/<token>[#ca=<fingerprint>] when the environment names the sign-in domain, else None."""
    env = os.environ if env is None else env
    domain = (env.get('STORAGEFORGE_AUTH_DOMAIN') or '').strip().lower().rstrip('.')
    if not domain:
        return None
    port = (env.get('STORAGEFORGE_HTTPS_PORT') or '8443').strip()
    return f'https://{domain}{"" if port == "443" else ":" + port}{url_path(token)}{fragment(ca)}'


def _seconds(days) -> int:
    try:
        secs = round(float(days) * 86400)
    except (TypeError, ValueError):
        raise InviteError('days is a number') from None
    if not MIN_SECONDS <= secs <= MAX_SECONDS:
        raise InviteError('a link lasts from 1 hour to 30 days')
    return secs


# ── the pasted list ─────────────────────────────────────────────────
def parse_rows(text: str) -> tuple[list[dict], list[dict]]:
    """(rows {username, email, role}, errors {line, text, reason}). Blank lines are skipped, a header line is skipped, a name given twice
    is an error from its second line on. More than MAX_ROWS lines are all refused with one error."""
    lines = [(n, l) for n, l in enumerate((text or '').splitlines(), 1) if l.strip()]
    if lines and [c.strip().lower() for c in next(csv.reader([lines[0][1]]))] == list(HEADER):
        lines = lines[1:]
    if len(lines) > MAX_ROWS:
        return [], [{'line': 0, 'text': '', 'reason': f'at most {MAX_ROWS} people at a time ({len(lines)} given): nobody was made'}]
    rows, errors, seen = [], [], set()
    for n, line in lines:
        def bad(reason):
            errors.append({'line': n, 'text': line.strip()[:200], 'reason': reason})
        try:
            cells = [c.strip() for c in next(csv.reader([line], skipinitialspace=True))]
        except csv.Error as exc:
            bad(str(exc))
            continue
        if len(cells) == 2:
            cells = [cells[0], '', cells[1]]
        if len(cells) != 3:
            bad('write name, email, role (the email may be left empty)')
            continue
        name, email, role = cells
        if not authelia.USER.fullmatch(name):
            bad('a name is letters, digits and . _ - (at most 64), starting with a letter or digit')
        elif name.lower() in seen:
            bad(f'{name} is on an earlier line')
        elif email and not (len(email) <= 254 and EMAIL.fullmatch(email)):
            bad(f'{email} is not an email address')
        elif not role:
            bad('no role')
        else:
            seen.add(name.lower())
            rows.append({'username': name, 'email': email, 'role': role})
    return rows, errors


# ── making them ─────────────────────────────────────────────────────
def _audit(audit, action, detail):
    audit(action, detail)


def _insert(conn, username, token, role, email, actor, secs, offer_device, now, locked) -> None:
    conn.execute('INSERT INTO account_invites (username, token_sha256, role, email, created_by, created_at, expires_at, offer_device, locked_sha256) '
                 'VALUES (:u, :h, :r, :e, :b, :t, :x, :o, :l)',
                 {'u': username, 'h': _hash(token), 'r': role, 'e': email, 'b': actor, 't': now, 'x': now + secs, 'o': 1 if offer_device else 0, 'l': locked})


def _check_row(conn, where, row: dict, groups: dict) -> tuple[str, str, str]:
    """(username, email to store in the users file, group) or InviteError saying why this row cannot be made."""
    name, role = str(row.get('username') or ''), str(row.get('role') or '')
    email = str(row.get('email') or '').strip()
    if not authelia.USER.fullmatch(name):
        raise InviteError('a name is letters, digits and . _ - (at most 64), starting with a letter or digit')
    if email and not (len(email) <= 254 and EMAIL.fullmatch(email)):
        raise InviteError(f'{email} is not an email address')
    group = groups.get(role)
    if not group:
        raise InviteError('no group maps to this role')
    existing = {u['username']: u for u in authelia.list_users(where)}
    if any(n.lower() == name.lower() for n in existing) or conn.scalar('SELECT 1 FROM users WHERE lower(username) = :n', {'n': name.lower()}):
        raise InviteError(f'there is an account {name} already: invites are for new accounts')
    stored = email or f'{name}@{INVALID_DOMAIN}'
    if any(str(u['email'] or '').lower() == stored.lower() for u in existing.values()):
        raise InviteError(f'{stored} belongs to another account: an address is one person\'s')
    return name, stored, group


def _revoke_open(conn, username: str, now: int) -> None:
    conn.execute('UPDATE account_invites SET revoked_at = :t WHERE lower(username) = :u AND used_at IS NULL AND revoked_at IS NULL',
                 {'t': now, 'u': username.lower()})


def create(conn, where, rows: list[dict], actor: str, days: float = DEFAULT_DAYS, offer_device: bool = False, *, audit) -> list[dict]:
    """One result per row: {username, ok, token, url_path} or {username, ok: False, reason}. The account is made first and the invite row
    after (links still open for that name are taken back in the same step); when the row cannot be written the account is removed again.
    A refused `days` raises InviteError before anything is made. audit(action, detail) writes the audit entry."""
    secs = _seconds(days)
    groups = identity.groups_of_role(conn)
    out = []
    for row in rows:
        name = str((row or {}).get('username') or '')
        try:
            with authelia.lock(where):                 # the checks and the write are one step: nobody takes the address between them
                name, email, group = _check_row(conn, where, row, groups)
                token = secrets.token_urlsafe(32)
                locked = authelia.locked_hash()
                authelia.add_user(where, name, None, [group], email=email, display_name=name, password_hash=locked)
            try:
                with conn.tx():
                    now = int(time.time())
                    _revoke_open(conn, name, now)
                    _insert(conn, name, token, row['role'], email, actor, secs, offer_device, now, hashlib.sha256(locked.encode()).hexdigest())
                    _audit(audit, 'invite.create', {'username': name, 'role': row['role'], 'days': round(secs / 86400, 4)})
            except BaseException:
                try:
                    authelia.remove_user(where, name, expect_sha256=hashlib.sha256(locked.encode()).hexdigest())
                except authelia.AutheliaError:
                    pass
                raise
        except (InviteError, authelia.AutheliaError) as exc:
            out.append({'username': name, 'ok': False, 'reason': str(exc)})
            continue
        except Exception as exc:
            out.append({'username': name, 'ok': False, 'reason': f'could not be made: {exc}'})
            continue
        out.append({'username': name, 'ok': True, 'token': token, 'url_path': url_path(token)})
    return out


def _latest(conn, username: str) -> dict | None:
    return conn.one('SELECT * FROM account_invites WHERE lower(username) = :u ORDER BY id DESC LIMIT 1', {'u': (username or '').lower()})


def _open_one(conn, where, username: str) -> dict:
    """The person's latest invite when it is still the one that made their account and nobody has gone through it: not taken back, not
    spent, no password set through it, and the account still holds the locked hash it was made with. Else InviteError."""
    row = _latest(conn, username)
    if not row:
        raise InviteError(f'no invite for {username}')
    if row['revoked_at']:
        raise InviteError(f'the link of {row["username"]} was taken back: invite them again')
    if row['used_at'] or row['password_set_at']:
        raise InviteError(f'{row["username"]} already joined')
    if authelia.password_sha256(where, row['username']) != row['locked_sha256']:
        raise InviteError(f'{row["username"]} has no account made for this link any more: invite them again')
    return row


def _claim(conn, row: dict, now: int) -> None:
    """Takes the link back, only while it is still open and has no password: a password set a moment ago wins over us."""
    got = conn.execute('UPDATE account_invites SET revoked_at = :t WHERE id = :i AND used_at IS NULL AND revoked_at IS NULL AND password_set_at IS NULL',
                       {'t': now, 'i': row['id']})
    if got.rowcount != 1:
        raise InviteError(f'{row["username"]} already joined')


def renew(conn, username: str, actor: str, days: float = DEFAULT_DAYS, *, where, audit, offer_device: bool | None = None) -> dict:
    """A new link for a person who has not started joining: the old link is revoked. Refused for a person who set a password, joined,
    whose link was taken back, or whose account is no longer the one made for the invite. The users file is not written."""
    secs = _seconds(days)
    old = _open_one(conn, where, username)
    token, now = secrets.token_urlsafe(32), int(time.time())
    with conn.tx():
        _claim(conn, old, now)
        _insert(conn, old['username'], token, old['role'], old['email'], actor, secs, old['offer_device'] if offer_device is None else offer_device,
                now, old['locked_sha256'])
        _audit(audit, 'invite.renew', {'username': old['username'], 'days': round(secs / 86400, 4)})
    return {'username': old['username'], 'token': token, 'url_path': url_path(token)}


def revoke(conn, username: str, actor: str, *, where, audit) -> None:
    """Takes the link back and removes the account that was made for it, while its person has not set a password. Refused for one who
    has, for a link already taken back and for an account that is not the one made for the link."""
    old = _open_one(conn, where, username)
    with conn.tx():
        _claim(conn, old, int(time.time()))
        _audit(audit, 'invite.revoke', {'username': old['username']})
    try:
        authelia.remove_user(where, old['username'], expect_sha256=old['locked_sha256'])
    except authelia.AutheliaError:
        pass                                   # the account was changed after the check: it stays


_OPEN = 'used_at IS NULL AND revoked_at IS NULL'


def open_count(conn) -> int:
    """Links not spent and not taken back (expired ones too: rotation.py counts them as it takes them back)."""
    return conn.scalar(f'SELECT count(*) FROM account_invites WHERE {_OPEN}') or 0


def revoke_all(conn, where) -> dict:
    """Every open link taken back at once (rotation.py: when something may have leaked), and the account made for each removed while
    nobody has set its password, as revoke() does. An account whose password was set, through the link or behind it, stays: the users
    file is checked for the hash it was made with, under its lock. {revoked: rows taken back, removed: the accounts removed}."""
    now = int(time.time())
    with conn.tx():
        rows = conn.dicts(f'SELECT id, username, password_set_at, locked_sha256 FROM account_invites WHERE {_OPEN}')
        revoked = [r for r in rows
                   if conn.execute(f'UPDATE account_invites SET revoked_at = :t WHERE id = :i AND {_OPEN}', {'t': now, 'i': r['id']}).rowcount == 1]
    removed = []
    unused = [r for r in revoked if not r['password_set_at']]
    if unused:
        try:
            with authelia.lock(where):
                for r in unused:
                    try:
                        authelia.remove_user(where, r['username'], expect_sha256=r['locked_sha256'])
                        removed.append(r['username'])
                    except authelia.AutheliaError:
                        pass                       # changed after the link was made, or already gone: it stays as it is
        except (OSError, authelia.AutheliaError):
            pass                                   # no sign-in folder here: the links are taken back all the same
    return {'revoked': len(revoked), 'removed': sorted(removed)}


def _status(row: dict, now: int) -> str:
    if row['used_at']:
        return 'joined'
    if row['revoked_at']:
        return 'revoked'
    return 'expired' if row['expires_at'] <= now else 'invited'


def listing(conn, now: int | None = None) -> list[dict]:
    """Each person's latest invite and where it stands: invited, joined, expired or revoked. Never the token."""
    now = int(time.time()) if now is None else now
    out, seen = [], set()
    for r in conn.dicts('SELECT * FROM account_invites ORDER BY id DESC'):
        if r['username'].lower() in seen:
            continue
        seen.add(r['username'].lower())
        out.append({'username': r['username'], 'role': r['role'], 'email': r['email'], 'status': _status(r, now), 'created_by': r['created_by'],
                    'created_at': r['created_at'], 'expires_at': r['expires_at'], 'password_set': bool(r['password_set_at']),
                    'offer_device': bool(r['offer_device'])})
    return sorted(out, key=lambda r: r['username'].lower())


# ── the link, as the public page uses it ────────────────────────────
def check(conn, token: str, now: int | None = None) -> dict | None:
    """The invite row the token opens, or None: unknown, spent, revoked and expired links all look the same."""
    if not isinstance(token, str) or not 20 <= len(token) <= 200:
        return None
    row = conn.one('SELECT * FROM account_invites WHERE token_sha256 = :h', {'h': _hash(token)})
    now = int(time.time()) if now is None else now
    if not row or row['used_at'] or row['revoked_at'] or row['expires_at'] <= now:
        return None
    return row


def finished(conn, token: str) -> bool:
    """Whether the token's invite went all the way through (finish): the public page then says done and nothing more."""
    if not isinstance(token, str) or not 20 <= len(token) <= 200:
        return False
    return bool(conn.scalar('SELECT 1 FROM account_invites WHERE token_sha256 = :h AND used_at IS NOT NULL AND revoked_at IS NULL',
                            {'h': _hash(token)}))


def set_password(conn, where, token: str, password: str, now: int | None = None) -> str:
    """The person's password, once: of two requests that race, one wins and the other gets InviteError. The account's hash changes in
    the same step, and the claim is undone when it cannot."""
    try:
        authelia.check_password(password)
    except authelia.AutheliaError as exc:
        raise InviteError(str(exc)) from None
    row = check(conn, token, now)
    if not row or row['password_set_at']:
        raise InviteError('this link is used up, expired or taken back')
    now = int(time.time()) if now is None else now
    with conn.tx():
        got = conn.execute('UPDATE account_invites SET password_set_at = :t WHERE id = :i AND password_set_at IS NULL AND used_at IS NULL '
                           'AND revoked_at IS NULL AND expires_at > :t', {'t': now, 'i': row['id']})
        if got.rowcount != 1:
            raise InviteError('this link is used up, expired or taken back')
        try:
            authelia.set_password(where, row['username'], password, expect_sha256=row['locked_sha256'])
        except authelia.AutheliaError as exc:
            raise InviteWriteError(f'the account could not be updated: {exc}') from None
    return row['username']


def finish(conn, token: str, now: int | None = None) -> bool:
    """The link is spent: the person has set a password and registered their second factor. False when it was not open."""
    now = int(time.time()) if now is None else now
    with conn.tx():
        got = conn.execute('UPDATE account_invites SET used_at = :t WHERE token_sha256 = :h AND used_at IS NULL AND revoked_at IS NULL '
                           'AND password_set_at IS NOT NULL', {'t': now, 'h': _hash(token)})
        return got.rowcount == 1


def signed_in(conn, username: str, *, audit, now: int | None = None) -> bool:
    """The person reached the web UI past the sign-in service, so with a password and a second factor (its policy for every name is
    two_factor): their invite is spent, when its password was set through it. True when one was. audit(action, detail) writes it."""
    now = int(time.time()) if now is None else now
    with conn.tx():
        got = conn.execute('UPDATE account_invites SET used_at = :t WHERE lower(username) = :u AND used_at IS NULL AND revoked_at IS NULL '
                           'AND password_set_at IS NOT NULL', {'t': now, 'u': (username or '').lower()})
        if got.rowcount:
            _audit(audit, 'invite.finish', {'username': username})
    return bool(got.rowcount)
