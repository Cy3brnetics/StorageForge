"""Web routes of the setup wizard: invites (invites.py), the public invite page, the web authority's downloads and the Setup page's state.

Admin (signed in; writes take a fresh second factor and are audited):
    GET  /api/setup/invites                     each person's latest invite and where it stands, never a token or a link
    POST /api/setup/invites                     {text, days, offer_device}: one account and link per pasted line; the full link (and a
                                                QR code of it) is in this answer and nowhere else, ever. Once there is a web authority
                                                the link ends in #ca=<its fingerprint> (invites.fragment), as a renewed one does
    POST /api/setup/invites/<name>/renew|revoke a new link (the old one stops working), or the link and its unused account taken back
    GET  /api/setup/state                       the signer's state.json, people and servers counted, whether this person put Setup away,
                                                whether the code receiver runs (codes: off, running or down),
                                                and where a phone downloads the authority (its address and a QR code of it)
    POST /api/setup/dismiss                     {dismissed}: this person puts the Setup page away (it no longer opens at sign-in), or
                                                takes it back; their own account only, audited, limited
    GET  /api/setup/codes?user=NAME             {username, code}: the confirmation code the sign-in service just mailed that person, if
                                                any (codecatch.py); a fresh second factor, audited (codes.view, never the code), limited
    POST /api/setup/tls                         {kind}: a request for the signer (tlssigner.py): reissue, switch, new-authority
    POST /api/setup/servers/keys                {text, fingerprints, user}: the pasted hosts read (hostbatch.parse_targets) and each
                                                one's SSH key fetched, matched against the pasted ssh-keygen -lf lines; trusts nothing
    POST /api/setup/servers/connect             {rows: [{host, port, user, fingerprint}], password | passwords_csv, options, key}: the
                                                batch, in a thread of its own (hostbatch.start); {batch_id}. A row whose fingerprint
                                                the fetch did not show this person, or the pasted list contradicts, is refused
    GET  /api/setup/servers/<batch_id>          the batch: one row per host, its scan's state read now
    POST /api/setup/servers/<batch_id>/retry    {hosts, password | passwords_csv}: those hosts of the batch again (a password again)

Public (no sign-in: the person has no account yet; the token is the key, and only its hash is stored):
    GET  /invite/<token>                        the page. A link that is unknown, spent, expired or taken back gets the same page with
                                                a 404 after the same work (one lookup, one audit row), so neither the answer nor its
                                                time tells them apart; the page learns its step from status
    GET  /invite/<token>/status                 {step, ca_fingerprint, portal_url, device}: trust, password or factor; done (and
                                                nothing else) once the invite went all the way through
    POST /invite/<token>/password               {password}: once; of two posts one wins
    GET  /invite/<token>/code                   {code}: the confirmation code mailed to this account (or null), once its password was set
                                                through the link and while the link is open; a limit of its own, as the page asks often
    GET  /invite/assets/<name>                  the page's script, styles and words
    GET  /ca, /ca.crt|cer|mobileconfig          the web authority, for a device to trust (the certificate, public)

A person's own code (the sign-in service lets one factor through to these two paths and no others: authelia.ONE_FACTOR_PATHS):
    GET  /account/code                          the page: go back to the portal's tab and type the code shown here; 30 a minute per
                                                person, a budget of its own
    GET  /api/account/code                      {code}: the code mailed to the person the proxy's Remote-User names (or null); 30 a
                                                minute per person; audited (codes.self_view) the first time each code is shown, never
                                                the code. Who it is comes from the proxy's identity headers on that request alone
                                                (identity.identity, the trusted proxy and its secret): no headers, 401, whatever app
                                                session the browser has; and no request here signs anyone in to the web UI or spends a
                                                link (server.py, the request loader). The code is the one mailed to the address the
                                                users file has for that name, the address the sign-in service mailed it to, not the
                                                Remote-Email header: one source, the same one codecatch.py matches, and unique there.
                                                Only for an account with no second factor yet: the app asks the sign-in service (POST
                                                /api/user/info, with the person's own session) at each request, and an account that
                                                has one gets {code: null, second_factor: true} (it confirms it is them with that
                                                factor; authelia.config, identity_validation); no answer, or one without all three
                                                kinds of factor as booleans, 503 and no code. The session asked about must be the
                                                one the proxy named: one sign-in cookie only, and the answer's display name (4.39
                                                gives no username there) that of the users file for Remote-User and Remote-Name's

The link is spent (invites.signed_in) when its person first reaches the web UI past the sign-in service, which takes two factors for
every name: the portal sends them on to the web UI once they have added a second factor and used it; the page's status then says done.

Each public route is limited per client address, as the proxy reports it (server._FromProxy), here and at the proxy (limit_req). The
token is in no log: the app writes the path of an invite route as /invite/… (log_path), and the proxy keeps no access log and writes
no error line for those routes."""
from __future__ import annotations

import collections
import json
import os
import re
import time
from pathlib import Path

from flask import Response, abort, jsonify, request, send_from_directory
from flask_login import current_user, login_required
from cryptography import x509
from cryptography.x509.oid import NameOID

from . import authelia, branding, codecatch, hostbatch, identity, invites, keyinstall, qrsvg, tlssigner, users, webca

STATIC = Path(__file__).with_name('static')
PUBLIC_LIMIT = '10 per minute'
INVITE_LIMIT = '10 per minute'           # an admin's invite writes (create, renew, revoke together), per account
TLS_LIMIT = '6 per hour'                 # requests to the signer, per account: each leaves a file for it
ASSETS = ('invite.js', 'mycode.js', 'i18n.js', 'locales.js', 'style.css', 'tokens.css')   # also the own-code page's: one factor reaches no others
NOT_OPEN = 'this link does not work: it was used, it expired or it was taken back. Ask whoever invited you for a new one'
_STAND_IN = 'x' * 43                     # looked up in place of a token of the wrong length, so it costs what a real lookup does
_TOKEN_PATH = re.compile(r'^/invite/(?!assets/)[^/]+')
DISMISSED_KEY = 'setup.dismissed'        # settings: the accounts that put the Setup page away
DISMISS_LIMIT = '20 per minute'          # a person putting their own Setup page away or back, per account


def log_path(path: str) -> str:
    """A request's path as a log may hold it: an invite link's token is left out."""
    return _TOKEN_PATH.sub('/invite/…', path or '')


def req_dir() -> Path:
    return Path(os.environ.get('STORAGEFORGE_TLSREQ_DIR') or tlssigner.TLSREQ_DIR)


def _label(pem: bytes) -> str:
    cn = x509.load_pem_x509_certificate(pem).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(cn[0].value) if cn else 'web'


def register(web, ctx):
    core, conn, actor, json_body, limiter, db = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.limiter, ctx.db
    password_confirmed = ctx.password_confirmed
    try:
        names = authelia.sites_from_env()
    except authelia.AutheliaError:
        names = []                       # server.py says so at start; a link then names the address it was asked by
    tailnet = (os.environ.get('STORAGEFORGE_TS_DOMAIN') or '').strip().lower().rstrip('.')
    per_address = limiter.shared_limit(PUBLIC_LIMIT, scope='invite', error_message='too many tries from this address: wait a minute')
    downloads = limiter.shared_limit(PUBLIC_LIMIT, scope='ca', error_message='too many downloads from this address: wait a minute')
    invite_writes = limiter.shared_limit(INVITE_LIMIT, scope='setup-invites', key_func=lambda: f'setup-invites:{current_user.get_id()}',
                                         error_message='too many invite changes: wait a minute')
    tls_writes = limiter.limit(TLS_LIMIT, key_func=lambda: f'setup-tls:{current_user.get_id()}',
                               error_message='too many certificate requests: wait a while')
    # the invite page asks for its code every few seconds: a limit of its own, so it never uses up the page's
    code_polls = limiter.shared_limit(f'{codecatch.POLL_PER_MINUTE} per minute', scope='invite-code',
                                      error_message='too many tries from this address: wait a minute')
    code_views = limiter.limit(f'{codecatch.ADMIN_PER_MINUTE} per minute', key_func=lambda: f'setup-codes:{current_user.get_id()}',
                               error_message='too many looks at codes: wait a minute')
    # a person's own code, asked for as often as the invite page asks: per person (the proxy's Remote-User, believed by then: a request
    # whose identity headers are not the proxy's was refused before any route), else per address
    def own_key() -> str:
        return f'account-code:{(request.headers.get("Remote-User") or "").lower() or request.remote_addr}'
    own_polls = limiter.limit(f'{codecatch.POLL_PER_MINUTE} per minute', key_func=own_key, error_message='too many tries: wait a minute')
    # the page the same per person, a budget of its own (a reload never stops the code from answering): each refused visit is audited
    own_pages = limiter.limit(f'{codecatch.POLL_PER_MINUTE} per minute', key_func=lambda: 'page-' + own_key(),
                              error_message='too many tries: wait a minute')

    def base() -> str:
        """https://<the name this request came by>[:port]: the port is the sign-in name's, as the proxy passes the name without it."""
        site = authelia.site_of(request.host, names)
        return authelia.public_url(*site) if site else f'https://{request.host}'

    def above_me(role: str) -> str | None:
        """Why this account may not invite, renew or take back a person of this role (one that can do more than it can), else None.
        The one rule for all three."""
        if users.permissions_of(conn(), role) <= current_user.permissions:
            return None
        return f'the role {role} can do things your account cannot'

    def audit(action: str, detail: dict, outcome: str = 'ok'):
        core.audit(conn(), actor(), action, outcome, None, detail)

    # ── admin ───────────────────────────────────────────────────────
    @web.get('/api/setup/invites')
    @login_required
    def api_setup_invites_list():
        return jsonify(people=invites.listing(conn()))

    @web.post('/api/setup/invites')
    @login_required
    @password_confirmed
    @invite_writes
    def api_setup_invites():
        body = json_body()
        rows, errors = invites.parse_rows(str(body.get('text') or ''))
        mine, refused = [], {}
        for row in rows:
            why = above_me(row['role'])
            if why is None:
                mine.append(row)
            else:
                refused[row['username']] = {'username': row['username'], 'ok': False, 'reason': why}
        try:
            made = invites.create(conn(), authelia.folder(), mine, current_user.username, body.get('days', invites.DEFAULT_DAYS),
                                  body.get('offer_device') is True, audit=audit)
        except invites.InviteError as exc:
            return jsonify(error=str(exc)), 400
        by_name = {m['username']: m for m in made}
        frag = invites.fragment(invites.ca_fingerprint())
        results = []
        for row in rows:
            got = refused.get(row['username']) or by_name.get(row['username'])
            if got is None:
                continue
            if not got['ok']:                          # every refusal is audited: the role above this account's, or the invite's own
                audit('invite.create', {'username': row['username'], 'role': row['role'], 'reason': got['reason']}, 'denied')
            if got['ok']:
                url = base() + got['url_path'] + frag
                got = {'username': got['username'], 'ok': True, 'url': url, 'qr_svg': qrsvg.svg(url) or None}
            results.append(got)
        return jsonify(results=results, errors=errors)

    def person(name: str, action: str) -> dict:
        row = next((p for p in invites.listing(conn()) if p['username'].lower() == name.lower()), None)
        if row is None:
            abort(409, description=f'no invite for {name}')
        why = above_me(row['role'])
        if why:
            audit(f'invite.{action}', {'username': row['username'], 'reason': why}, 'denied')
            abort(403, description=why)
        return row

    @web.post('/api/setup/invites/<name>/renew')
    @login_required
    @password_confirmed
    @invite_writes
    def api_setup_invite_renew(name):
        body = json_body()
        person(name, 'renew')
        offer, days = body.get('offer_device'), body.get('days', invites.DEFAULT_DAYS)
        try:
            invites._seconds(days)
        except invites.InviteError as exc:
            return jsonify(error=str(exc)), 400
        try:
            got = invites.renew(conn(), name, current_user.username, days, where=authelia.folder(),
                                audit=audit, offer_device=offer if isinstance(offer, bool) else None)
        except invites.InviteError as exc:
            return jsonify(error=str(exc)), 409
        url = base() + got['url_path'] + invites.fragment(invites.ca_fingerprint())
        return jsonify(username=got['username'], url=url, qr_svg=qrsvg.svg(url) or None)

    @web.post('/api/setup/invites/<name>/revoke')
    @login_required
    @password_confirmed
    @invite_writes
    def api_setup_invite_revoke(name):
        json_body()
        person(name, 'revoke')
        try:
            invites.revoke(conn(), name, current_user.username, where=authelia.folder(), audit=audit)
        except invites.InviteError as exc:
            return jsonify(error=str(exc)), 409
        return jsonify(revoked=name)

    def dismissed_list(c) -> list:
        try:
            got = json.loads(c.scalar('SELECT value_json FROM settings WHERE key = :k', {'k': DISMISSED_KEY}) or '[]')
        except ValueError:
            return []
        return [n for n in got if isinstance(n, str)] if isinstance(got, list) else []

    @web.get('/api/setup/state')
    @login_required
    def api_setup_state():
        people = collections.Counter(p['status'] for p in invites.listing(conn()))
        tls = tlssigner.read_state(req_dir())
        servers = {'total': conn().scalar('SELECT count(*) FROM hosts') or 0,
                   'scanned': conn().scalar('SELECT count(*) FROM hosts WHERE last_scanned_at IS NOT NULL') or 0}
        # a step is done once it can be seen done: the web certificate from the authority and covering every name, someone invited,
        # a server scanned. Setup is finished when all three are; until then it opens for an admin at sign-in (unless put away)
        done = {'authority': tls.get('mode') == 'authority' and not tls.get('uncovered'),
                'people': people.get('invited', 0) + people.get('joined', 0) > 0, 'servers': servers['scanned'] > 0}
        ca_url = base() + '/ca.crt'
        resp = jsonify(tls=tls, people={s: people.get(s, 0) for s in ('invited', 'joined', 'expired', 'revoked')}, servers=servers,
                       done=done, finished=all(done.values()), dismissed=current_user.username in dismissed_list(conn()),
                       codes=codecatch.status(),
                       ca_url=ca_url, ca_qr_svg=(qrsvg.svg(ca_url) or None) if authority() is not None else None)
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    dismiss_writes = limiter.limit(DISMISS_LIMIT, key_func=lambda: f'setup-dismiss:{current_user.get_id()}',
                                   error_message='too many changes: wait a minute')

    @web.post('/api/setup/dismiss')
    @login_required
    @dismiss_writes
    def api_setup_dismiss():
        """This person's own Setup page put away (it no longer opens at sign-in) or back: the list is read and written in one transaction,
        so two people at once both land in it."""
        want = json_body().get('dismissed')
        if not isinstance(want, bool):
            return jsonify(error='dismissed is true or false'), 400
        me = current_user.username
        c = conn()
        with c.tx():
            c.execute('INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (:k, :v, :t, :a) ON CONFLICT (key) DO NOTHING',
                      {'k': DISMISSED_KEY, 'v': '[]', 't': int(time.time()), 'a': me})
            if c.dialect != 'sqlite':                     # sqlite's BEGIN IMMEDIATE holds the write lock already
                c.execute('SELECT value_json FROM settings WHERE key = :k FOR UPDATE', {'k': DISMISSED_KEY})
            names = [n for n in dismissed_list(c) if n != me]
            if want:
                names.append(me)
            c.execute('UPDATE settings SET value_json = :v, updated_at = :t, updated_by = :a WHERE key = :k',
                      {'k': DISMISSED_KEY, 'v': json.dumps(sorted(names)), 't': int(time.time()), 'a': me})
        audit('setup.dismiss', {'dismissed': want})
        return jsonify(dismissed=want)

    @web.get('/api/setup/codes')
    @login_required
    @password_confirmed
    @code_views
    def api_setup_codes():
        """The code the sign-in service just mailed a person, for an admin helping them: of a role no wider than this account's."""
        name = str(request.args.get('user') or '').strip()[:64]
        if not name:
            return jsonify(error='say whose: ?user=NAME'), 400
        person = next((u for u in authelia.list_users(authelia.folder()) if u['username'].lower() == name.lower()), None)
        role = identity.role_for(conn(), person['groups'], identity.mapping(conn())) if person else None
        why = None if person is None else (above_me(role) if role else 'this account is in no group that is given a role here')
        if person is None or why:
            audit('codes.view', {'username': name, 'shown': False}, 'denied')
            return (jsonify(error=f'no account {name}'), 404) if person is None else (jsonify(error=why), 403)
        code = codecatch.STORE.take(person['email'], time.time()) if person['email'] else None
        audit('codes.view', {'username': person['username'], 'shown': code is not None})
        resp = jsonify(username=person['username'], code=code)
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @web.post('/api/setup/tls')
    @login_required
    @password_confirmed
    @tls_writes
    def api_setup_tls():
        kind = str(json_body().get('kind') or '')
        if kind not in tlssigner.KINDS:
            return jsonify(error=f'kind is one of {", ".join(tlssigner.KINDS)}'), 400
        try:
            rid = tlssigner.request(req_dir(), kind, current_user.username)
        except OSError:
            return jsonify(error='the certificate service has not started yet: try again once the whole stack is up'), 503
        audit('tls.request', {'kind': kind, 'request': rid})
        return jsonify(request=rid, kind=kind), 202

    # ── servers in bulk (hostbatch.py) ──────────────────────────────
    batch_writes = limiter.shared_limit(hostbatch.BATCH_LIMIT, scope='setup-servers', key_func=lambda: f'setup-servers:{current_user.get_id()}',
                                        error_message='too many server batches: wait a while')
    key_fetches = limiter.limit(hostbatch.KEYS_LIMIT, key_func=lambda: f'setup-server-keys:{current_user.get_id()}',
                                error_message='too many key fetches: wait a while')

    def passwords_from(body: dict):
        """One password for all (password), or host,password lines (passwords_csv): never both, never kept beyond the batch."""
        one, csv_text = body.get('password'), body.get('passwords_csv')
        if bool(one) == bool(csv_text):
            raise ValueError('give one password for all servers, or one per server as host,password lines: one of the two')
        if one:
            if not isinstance(one, str):
                raise ValueError('password is text')
            return one
        got, errors = hostbatch.parse_passwords(str(csv_text))
        if errors:
            raise ValueError('passwords: ' + '; '.join(f'line {e["line"]}: {e["reason"]}' for e in errors[:5]))
        return got

    def batch_options(body: dict) -> dict:
        options = body.get('options') or {}
        if not isinstance(options, dict) or set(options) - set(hostbatch.OPTIONS):
            raise ValueError(f'options are {", ".join(hostbatch.OPTIONS)}')
        if any(options.get(o) for o in hostbatch.NOT_YET):
            abort(400, description='installing the agent and joining the storage network from here are not available yet: they need '
                                   'deploy access on each server first (Deploy, access), then Agents or the storage network page')
        if options.get('scan'):
            ctx.need('scans.run')
        if options.get('trust_ca'):
            if options.get('scan') is not True:      # the plan names hosts by their scanned names: a new host has none until its scan
                abort(400, description='trusting the SSH authority needs the scan too: a server is planned by the name its scan gives it')
            ctx.need('plans.edit')
        return {o: options.get(o) is True for o in hostbatch.OPTIONS}

    @web.post('/api/setup/servers/keys')
    @login_required
    @password_confirmed
    @key_fetches
    def api_setup_server_keys():
        body = json_body()
        user = str(body.get('user') or 'root').strip()
        targets, errors = hostbatch.parse_targets(str(body.get('text') or ''), user)
        if not targets:
            return jsonify(error='no servers in the list', errors=errors), 400
        fps = hostbatch.parse_fingerprints(str(body.get('fingerprints') or ''))
        got = hostbatch.fetch_keys(targets, fingerprints=fps)
        hostbatch.remember(actor(), got)
        for r in got:
            core.audit(conn(), actor(), 'host.batch.fetch', 'failed' if r['error'] else 'ok', r['host'],
                       {'port': r['port'], 'match': r['match'], 'keys': [k['fingerprint'] for k in r['keys']], 'error': r['error']})
        return jsonify(hosts=got, errors=errors)

    def checked_rows(raw) -> tuple[list[dict], list[dict]]:
        if not isinstance(raw, list) or not raw:
            raise ValueError('rows is a list of {host, port, user, fingerprint}')
        if len(raw) > hostbatch.MAX_TARGETS:
            raise ValueError(f'at most {hostbatch.MAX_TARGETS} servers at once')
        rows, refused, seen = [], [], set()
        for x in raw:
            if not isinstance(x, dict):
                raise ValueError('rows is a list of {host, port, user, fingerprint}')
            host, user, fp = (str(x.get(k) or '').strip() for k in ('host', 'user', 'fingerprint'))
            port = x.get('port') or 22
            if not isinstance(port, int) or isinstance(port, bool):
                raise ValueError('port is a number')
            keyinstall.validate(host, user or 'root', port)
            if (host.lower(), port) in seen:
                continue
            seen.add((host.lower(), port))
            why = hostbatch.refused(actor(), host, port, fp)
            if why:
                refused.append({'host': host, 'port': port, 'reason': why})
            else:
                rows.append({'host': host, 'port': port, 'user': user or 'root', 'fingerprint': fp})
        return rows, refused

    @web.post('/api/setup/servers/connect')
    @login_required
    @password_confirmed
    @batch_writes
    def api_setup_servers_connect():
        body = json_body()
        ctx.need('access.manage')                        # it confirms host keys, as Keys -> Confirm does
        options = batch_options(body)
        rows, refused = checked_rows(body.get('rows'))
        if refused:          # nothing starts while one row is not confirmed: the page asks again, with nothing sent anywhere
            core.audit(conn(), actor(), 'host.batch.start', 'denied', None, {'refused': refused})
            return jsonify(error='some host keys are not confirmed', refused=refused), 400
        passwords = passwords_from(body)
        key = str(body.get('key') or hostbatch.DEFAULT_KEY).strip()
        made = hostbatch.ensure_key(db, conn(), key)
        if made:
            core.audit(conn(), actor(), 'vault.key.generate', 'ok', None, made)
        try:
            bid = hostbatch.start(db, core, rows, passwords, options, actor(), key)
        except hostbatch.BatchError as exc:
            return jsonify(error=str(exc)), 409
        finally:
            del passwords
        core.audit(conn(), actor(), 'host.batch.start', 'ok', None, {'batch': bid, 'hosts': len(rows), 'key': key, 'options': options})
        return jsonify(batch_id=bid), 202

    @web.get('/api/setup/servers/<batch_id>')
    @login_required
    def api_setup_servers_batch(batch_id):
        got = hostbatch.view(conn(), batch_id) if re.fullmatch(r'[0-9a-f]{32}', batch_id) else None
        if got is None:
            return jsonify(error='no such batch: it ended more than a day ago, or the server restarted'), 404
        return jsonify(got)

    @web.post('/api/setup/servers/<batch_id>/retry')
    @login_required
    @password_confirmed
    @batch_writes
    def api_setup_servers_retry(batch_id):
        body = json_body()
        ctx.need('access.manage')
        got = hostbatch.view(conn(), batch_id) if re.fullmatch(r'[0-9a-f]{32}', batch_id) else None
        if got is None:
            return jsonify(error='no such batch: it ended more than a day ago, or the server restarted'), 404
        hosts = body.get('hosts')
        if not isinstance(hosts, list) or not hosts:
            raise ValueError('hosts is a list of the batch\'s hosts to try again: host, host:port or {host, port}')
        wanted = set()
        for h in hosts:      # a host alone means each of its ports in the batch; host:port or {host, port} one of them
            if isinstance(h, dict) and isinstance(h.get('host'), str) and isinstance(h.get('port'), int) and not isinstance(h.get('port'), bool):
                wanted.add((h['host'].strip().lower().strip('[]'), h['port']))
            elif isinstance(h, str):
                name, port = h.strip().lower(), None
                if m := re.fullmatch(r'\[([^\]]+)\]:(\d+)|([^:]+):(\d+)', name):
                    name, port = (m[1] or m[3]), int(m[2] or m[4])
                name = name.strip('[]')
                matching = {(r['host'].lower(), r['port']) for r in got['rows'] if r['host'].lower() == name and port in (None, r['port'])}
                wanted |= matching or {(name, port)}
            else:
                raise ValueError('hosts is a list of the batch\'s hosts to try again: host, host:port or {host, port}')
        rows = [r for r in got['rows'] if (r['host'].lower(), r['port']) in wanted]
        if len(rows) != len(wanted):
            raise ValueError('only hosts of this batch can be tried again')
        if got['options']['scan']:
            ctx.need('scans.run')
        if got['options']['trust_ca']:
            ctx.need('plans.edit')
        passwords = passwords_from(body)
        try:
            hostbatch.start(db, core, rows, passwords, got['options'], actor(), got['key'], batch_id=batch_id)
        except hostbatch.BatchError as exc:
            return jsonify(error=str(exc)), 409
        finally:
            del passwords
        core.audit(conn(), actor(), 'host.batch.retry', 'ok', None, {'batch': batch_id, 'hosts': [r['host'] for r in rows]})
        return jsonify(batch_id=batch_id), 202

    # ── a person's own code, with one factor ────────────────────────
    def no_store(resp):
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    def own_person(at: str):
        """(the person the proxy names, None), or (None, the answer that refuses): 401 without identity headers, 403 for headers that
        are not the proxy's, for a person in no group that gives a role, or for one turned off here."""
        try:
            who = ctx.proxied()
        except identity.IdentityError as exc:
            return None, (jsonify(error=f'refused: {exc}'), 403)
        if who is None:
            return None, (jsonify(error='sign in required', signin='/authelia/'), 401)
        c = conn()
        why = None
        if identity.role_for(c, who['groups'], identity.mapping(c)) is None:
            why = 'your account is in no group that is given a role here'
        elif c.scalar('SELECT disabled_at FROM users WHERE lower(username) = lower(:n)', {'n': who['username']}) is not None:
            why = 'this account is turned off here'
        if why:
            core.audit(c, f'web:{who["username"]}', 'codes.self_view', 'denied', None, {'username': who['username'], 'at': at, 'why': why})
            return None, (jsonify(error=why), 403)
        return who, None

    @web.get('/account/code')
    @own_pages
    def account_code_page():
        _who, refused = own_person('page')
        if refused:
            return refused
        text = (STATIC / 'mycode.html').read_text(encoding='utf-8')
        resp = Response(branding.render(text, {**branding.get(conn()), 'logo': None, 'favicon': None}), mimetype='text/html')
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @web.get('/api/account/code')
    @own_polls
    def api_account_code():
        """The confirmation code the sign-in service mailed this person: by the users file's address for their name, nobody else's."""
        who, refused = own_person('code')
        if refused:
            return refused
        name = who['username']
        # Only an account with no second factor yet is shown a code: one that has one confirms it is them with it. Asked of the sign-in
        # service with this person's own session, at every request; no answer, no code
        person = next((u for u in authelia.list_users(authelia.folder()) if u['username'].lower() == name.lower()), None)
        if person is None or person['disabled']:
            return no_store(jsonify(code=None))           # no account to have mailed a code to
        cookies = request.cookies.getlist(authelia.COOKIE)
        if not cookies:
            return jsonify(error='sign in required', signin='/authelia/'), 401

        def refused(why: str):
            core.audit(conn(), f'web:{name}', 'codes.self_view', 'denied', None, {'username': name, 'why': why})
            return jsonify(error=f'refused: {why}'), 403
        if len(cookies) > 1:                               # which one the sign-in service read is not known
            return refused('more than one sign-in session cookie')
        info = ctx.elevation().user_info(cookies[0], request.remote_addr or '')
        if info is None:
            return jsonify(error='the sign-in service did not answer just now: try again in a moment'), 503
        # the session asked about must be the person the proxy names: 4.39's answer carries their display name (no username), the users
        # file's for Remote-User, and Remote-Name when the proxy sends it
        shown = info['display_name']
        if shown != (person['displayname'] or name) or (who['name'] and who['name'] != shown[:128]):
            return refused('the sign-in session is not this account\'s')
        email = person['email']
        now = time.time()
        code = codecatch.STORE.take(email, now) if email else None
        if info.get('has_totp') or info.get('has_webauthn') or info.get('has_duo'):
            if code is not None and codecatch.SELF_SEEN.first(f'withheld:{name}', code, now):     # once for each code held back
                core.audit(conn(), f'web:{name}', 'codes.self_view', 'denied', None, {'username': name, 'why': 'has a second factor'})
            return no_store(jsonify(code=None, second_factor=True))
        if code is not None and codecatch.SELF_SEEN.first(name, code, now):      # once for each code: no copy of it is kept for that
            core.audit(conn(), f'web:{name}', 'codes.self_view', 'ok', None, {'username': name})
        return no_store(jsonify(code=code))

    # ── public: the invite page ─────────────────────────────────────
    def opened(token: str, at: str):
        """The open invite the token is for, with its view or failure audited; None for every kind of bad link alike."""
        row = invites.check(conn(), token if 20 <= len(token) <= 200 else _STAND_IN)
        if row is None:
            audit('invite.fail', {'at': at}, 'denied')
        return row

    def authority() -> bytes | None:
        return tlssigner.read_ca(req_dir())

    def portal() -> str:
        return base() + '/authelia/'

    @web.get('/invite/<token>')
    @per_address
    def invite_page(token):
        row = opened(token, 'page')
        if row is not None:
            audit('invite.view', {'username': row['username']})
        # the operator's name, never a logo or icon: those are behind the sign-in at the proxy
        text = (STATIC / 'invite.html').read_text(encoding='utf-8')
        resp = Response(branding.render(text, {**branding.get(conn()), 'logo': None, 'favicon': None}), mimetype='text/html',
                        status=200 if row is not None else 404)
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @web.get('/invite/<token>/status')
    @per_address
    def invite_status(token):
        row = invites.check(conn(), token if 20 <= len(token) <= 200 else _STAND_IN)
        if row is None:
            if invites.finished(conn(), token):
                return jsonify(step='done')
            audit('invite.fail', {'at': 'status'}, 'denied')
            return jsonify(error=NOT_OPEN), 404
        ca = authority()
        if row['password_set_at']:
            step = 'factor'
        else:
            on_tailnet = bool(tailnet) and authelia.host_name(request.host) == tailnet
            step = 'trust' if ca is not None and not on_tailnet else 'password'
        return jsonify(step=step, ca_fingerprint=webca.fingerprint(ca) if ca is not None else None, portal_url=portal(),
                       device=bool(row['offer_device']) and 'sfnet.devices' in users.permissions_of(conn(), row['role']))

    @web.post('/invite/<token>/password')
    @per_address
    def invite_password(token):
        row = opened(token, 'password')
        if row is None or row['password_set_at']:
            if row is not None:
                audit('invite.fail', {'at': 'password', 'username': row['username'], 'why': 'already set'}, 'denied')
            return jsonify(error=NOT_OPEN), 404
        password = json_body().get('password')
        try:
            authelia.check_password(password)
        except authelia.AutheliaError as exc:
            return jsonify(error=str(exc)), 400
        try:
            name = invites.set_password(conn(), authelia.folder(), token, password)
        except invites.InviteWriteError:
            audit('invite.fail', {'at': 'password', 'username': row['username'], 'why': 'the users file could not be written'}, 'failed')
            return jsonify(error='your password could not be saved just now: nothing changed and your link still works. Try again in a '
                                 'moment'), 503
        except invites.InviteError:
            audit('invite.fail', {'at': 'password', 'username': row['username'], 'why': 'another request set it first'}, 'denied')
            return jsonify(error=NOT_OPEN), 404
        audit('invite.password', {'username': name})
        return jsonify(step='factor', portal_url=portal())

    @web.get('/invite/<token>/code')
    @code_polls
    def invite_code(token):
        """The code for this link's account, only once its password was set through the link, and while the link is open."""
        row = invites.check(conn(), token if 20 <= len(token) <= 200 else _STAND_IN)
        if row is None:
            audit('invite.fail', {'at': 'code'}, 'denied')
        if row is None or not row['password_set_at']:
            return jsonify(error=NOT_OPEN), 404
        code, first = codecatch.STORE.take_with_first(row['email'] or '', time.time())
        if first:
            audit('invite.code', {'username': row['username']})
        resp = jsonify(code=code)
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    @web.get('/invite/assets/<any(' + ', '.join(f'"{a}"' for a in ASSETS) + '):name>')
    def invite_asset(name):
        resp = send_from_directory(STATIC, name, max_age=0)
        resp.headers['Cache-Control'] = 'no-cache'
        return resp

    # ── public: the web authority ───────────────────────────────────
    @web.get('/ca')
    @web.get('/ca.<any(crt, cer, mobileconfig):ext>')
    @downloads
    def ca_download(ext='crt'):
        pem = authority()
        if pem is None:
            abort(404, description='this server has no web authority yet')
        label = _label(pem)
        mime, data = webca.exports(pem, label)[ext]
        filename = (re.sub(r'[^A-Za-z0-9._-]+', '-', label).strip('-.') or 'authority') + '.' + ext
        return Response(data, mimetype=mime, headers={'Content-Disposition': f'attachment; filename="{filename}"'})
