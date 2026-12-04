"""Web routes: post-quantum SSH key exchange (pqpolicy.py). Reading the policy, the exceptions and what each host offers takes security.view;
the hosts in it are shown only to those who also hold hosts.view, and the devices (and addresses probed before they were anything) only to
those who hold devices.view, as one host's or device's line takes hosts.view or devices.view, as its page does. Changing the policy takes
settings.manage, a fresh password and, for those who enrolled one, a touch on a hardware key; granting or removing an exception, and
acknowledging what is stale on a host, take the same and the view of the machine they are about (hosts.view, devices.view). Each is in the
audit log with its reason. Check now takes scans.run and the view of the machine it checks, as its answer is that machine's state; it
opens a TCP connection to the machine's SSH port and reads its key exchange offer: it never logs in. Check
all runs in the background, PROBE_ALL_POOL at a time and one at a time per server, and the page reads its progress and results from
GET /api/crypto/ssh. The crypto inventory (cryptoinventory.py) takes security.view, as the policy does, and shows its rows about hosts and
devices on the same terms: it reads what is recorded and opens no connection to a host. The command line and internal callers keep
everything."""
from __future__ import annotations

import threading
import time

from flask import abort, jsonify, request
from flask_login import current_user, login_required

from . import cryptoinventory, errlog, pqpolicy, pqtls

MAX_PROBE_ALL = 500
PROBE_ALL_POOL = 8              # probes at once
PROBE_ALL_RETRY = 30            # seconds a second Check all is told to wait


HIDDEN_WITHOUT = (('host', 'hosts.view'), ('address', 'hosts.view'), ('device', 'devices.view'))
SEES = dict(HIDDEN_WITHOUT)     # what granting or removing an exception of each type takes besides settings.manage


def hidden(perms) -> set:
    """The kinds of machine an account may not see: hosts (and the addresses of hosts not scanned yet) without hosts.view, devices (and
    addresses probed before they were anything) without devices.view, as on their own pages."""
    return {t for t, perm in HIDDEN_WITHOUT if perm not in perms}


def names(labels, hide) -> list:
    """The '<type> <name>' labels (pqpolicy's shared and shared_with) of the machines an account may see."""
    return [x for x in labels or [] if x.split(' ', 1)[0] not in hide]


def visible(o: dict, perms) -> dict:
    """The overview as an account may see it: hosts with hosts.view, devices (and probed addresses) with devices.view."""
    hide = hidden(perms)
    if not hide:
        return o
    o = dict(o)
    o['subjects'] = [x | {'shared': names(x.get('shared'), hide), 'shared_with': names(x.get('shared_with'), hide)}
                     for x in o['subjects'] if x['subject_type'] not in hide]
    # an address exception in an old spelling whose one form is where a machine is reached (reached) goes with that machine too; a
    # plain one stays the address's, and names (beside) only the machines also reached there that the account may see
    o['exceptions'] = [seen_exception(x, hide) for x in o['exceptions']
                       if x['subject_type'] not in hide and names(x.get('reached'), hide) == (x.get('reached') or [])]
    if 'device' in hide:
        o['unmatched'] = []
    return o


def seen_exception(x: dict, hide) -> dict:
    """One exceptions row with only the machines an account may see: beside_note is said again of those, and of the others unnamed."""
    x = x | {'shared_with': names(x.get('shared_with'), hide)}
    if x.get('beside'):
        b = names(x['beside'], hide)
        x |= {'beside': b, 'beside_note': pqpolicy.beside_note(x['subject'], b, unseen=len(b) < len(x['beside']))}
    return x


def visible_state(st: dict, perms) -> dict:
    """One host's or device's state as an account may see it: the other machines at its address only of the kinds it may see."""
    hide = hidden(perms)
    return st | {'shared': names(st.get('shared'), hide), 'shared_with': names(st.get('shared_with'), hide)} if hide else st


def visible_progress(p: dict | None, perms) -> dict | None:
    """Check all's progress as an account may see it. Its counts are of every host and device together, so only an account that may
    see both reads them; any other reads only whether it runs, who started it and when, which tells nothing of how many there are."""
    if not p:
        return None
    return {k: p.get(k) for k in ('running', 'by', 'started_at', 'finished_at')} if hidden(perms) else dict(p)


def visible_inventory(inv: dict, perms) -> dict:
    """The crypto inventory as an account may see it: a row about a host or an address (host, address or hosts set) only with
    hosts.view, a row about a device (device set) only with devices.view, and the summary counted again from what is left, so it tells
    nothing of what is hidden. The controller's own endpoints (the tls-peer rows) are no host or device, and stay. A row that counts
    machines of both kinds without being about one (detail_unseen: SSH host keys, host certificates) reads detail_unseen instead to
    an account that may not see them all."""
    hide = hidden(perms)
    if not hide:
        return inv

    def shown(r: dict) -> bool:
        return not (('host' in hide and (r.get('host') or r.get('address') or r.get('hosts'))) or ('device' in hide and r.get('device')))

    out = []
    for s in inv['sections']:
        rows = []
        for r in s['rows']:
            if not shown(r):
                continue
            unseen = r.get('detail_unseen')
            rows.append({k: v for k, v in r.items() if k != 'detail_unseen'} | {'detail': unseen} if unseen is not None else r)
        out.append(s | {'rows': rows})
    return inv | {'sections': out, 'summary': cryptoinventory.summary(out)}


def need_view(t: str, doing: str) -> None:
    """A 403 that says which view an account lacks for a kind of machine (SEES), rather than need()'s 'may not do this'."""
    perm = SEES[t]
    if perm not in current_user.permissions:
        what = {'host': 'a host', 'address': 'the address of a host not scanned yet', 'device': 'a network device'}[t]
        abort(403, description=f'{doing} {what} takes {perm}, which your account ({current_user.role}) does not have: ask an admin '
                               f'for a role with {perm}')


def device_named(c, host: str, dest: str) -> bool:
    """Whether the destination of what is installed on host is a device's (cryptoinventory.device_at, as its row says)."""
    from . import pqallow
    g = next((g for g in pqallow.by_destination(c) if g['host'].lower() == host.lower() and g['destination'].lower() == dest.lower()),
             {'destination': dest, 'artifacts': []})
    return bool(cryptoinventory.device_at(c, g))


def register(web, ctx):
    core, conn, actor, json_body, password_confirmed, need = ctx.core, ctx.conn, ctx.actor, ctx.json_body, ctx.password_confirmed, ctx.need
    step_up = ctx.step_up
    probe_all = {'lock': threading.Lock(), 'state': None}          # this server's Check all: one at a time

    def subject_type(value) -> str:
        t = str(value or 'host')
        if t not in pqpolicy.SUBJECT_TYPES:
            raise ValueError('type is host or device, or address for a host not scanned yet')
        return t

    def probe_type(value) -> str:
        # Check now reaches a machine StorageForge knows, where it reaches it: an address a caller names is never connected to
        t = str(value or 'host')
        if t not in ('host', 'device'):
            raise ValueError('Check now is for a known host or device')
        return t

    @web.get('/api/crypto/ssh')
    @login_required
    def api_crypto_ssh():
        o = visible(pqpolicy.overview(conn()), current_user.permissions)
        return jsonify(o | {'probe_all': visible_progress(probe_all['state'], current_user.permissions)})

    @web.get('/api/crypto/inventory')
    @login_required
    def api_crypto_inventory():
        perms = current_user.permissions
        inv = cryptoinventory.inventory(conn(), request_tls=pqtls.of_request(request.environ, request.headers), overview=lambda o: visible(o, perms))
        return jsonify(visible_inventory(inv, perms))

    @web.get('/api/crypto/ssh/host/<name>')
    @login_required
    def api_crypto_ssh_host(name):
        return jsonify(visible_state(pqpolicy.subject_state(conn(), 'host', pqpolicy.known_subject(conn(), 'host', name)), current_user.permissions))

    @web.get('/api/crypto/ssh/device/<name>')
    @login_required
    def api_crypto_ssh_device(name):
        return jsonify(visible_state(pqpolicy.subject_state(conn(), 'device', pqpolicy.known_subject(conn(), 'device', name)), current_user.permissions))

    @web.put('/api/crypto/ssh/policy')
    @login_required
    @password_confirmed
    @step_up
    def api_crypto_ssh_policy():
        body = json_body()
        before = pqpolicy.policy_mode(conn())
        mode = pqpolicy.set_policy_mode(conn(), str(body.get('mode') or ''), actor())
        core.audit(conn(), actor(), 'crypto.ssh_kex.policy', 'ok', None, {'from': before, 'to': mode})
        return jsonify(policy=mode)

    @web.post('/api/crypto/ssh/exceptions')
    @login_required
    @password_confirmed
    @step_up
    def api_crypto_ssh_grant():
        body = json_body()
        t = subject_type(body.get('type'))
        need_view(t, 'An exception for')    # an exception is for a machine the account may see: 'not a known device' would list them otherwise
        hide = hidden(current_user.permissions)
        ex = pqpolicy.grant(conn(), t, body.get('subject'), body.get('reason'), actor(), body.get('days'), hide=hide)
        core.audit(conn(), actor(), 'crypto.ssh_kex.exception', 'ok', ex['subject'] if t == 'host' else None,
                   {'type': t, 'subject': ex['subject'], 'reason': ex['reason'], 'expires_at': ex['expires_at']})
        return jsonify(ex | {'shared_with': names(ex.get('shared_with'), hide)}), 201

    @web.delete('/api/crypto/ssh/exceptions/<kind>/<name>')
    @login_required
    @password_confirmed
    @step_up
    def api_crypto_ssh_revoke(kind, name):
        t = subject_type(kind)
        need_view(t, 'Removing the exception of')
        # an address exception in an old spelling whose one form is where a machine of a kind the account may not see is reached is
        # listed with that machine, so it is removed only with that machine's view, and answered as nothing there, as acknowledge answers
        gone = pqpolicy.revoke(conn(), t, name, hide=hidden(current_user.permissions))
        if not gone:
            return jsonify(error=f'{name[:80]} has no key exchange exception'), 404
        core.audit(conn(), actor(), 'crypto.ssh_kex.exception_removed', 'ok', gone['subject'] if t == 'host' else None,
                   {'type': t, 'subject': gone['subject'], 'reason': gone['reason'], 'granted_by': gone['granted_by']})
        return jsonify(removed=gone)

    @web.post('/api/crypto/ssh/acknowledge')
    @login_required
    @password_confirmed
    @step_up
    def api_crypto_ssh_acknowledge():
        """{host, destination}: what is installed on host no longer allows classical key exchange to destination; {host, legacy: true}:
        nothing installed there by an earlier version still runs ssh with OpenSSH's default key exchange. The admin checked the host:
        only what is stale now is dropped (pqallow.acknowledge, acknowledge_legacy), and the audit entry says what."""
        from . import pqallow
        need('hosts.view')      # what is installed on a host is shown only with hosts.view, as its inventory row is
        body = json_body()
        host = str(body.get('host') or '').strip()
        dest = str(body.get('destination') or '').strip()
        if not host or bool(dest) == bool(body.get('legacy')):
            return jsonify(error='name the host, and either the destination (a stale allowance) or legacy: true (scripts from an '
                                 'earlier version)'), 400
        if body.get('legacy'):
            dropped = pqallow.acknowledge_legacy(conn(), host)
        elif 'device' in hidden(current_user.permissions) and device_named(conn(), host, dest):
            dropped = []        # a row about a device is shown only with devices.view, so it is acknowledged only with it, and answered
                                # as nothing there, so the answer tells nothing of which names are devices
        else:
            dropped = pqallow.acknowledge(conn(), host, dest)
        if not dropped:
            return jsonify(error=f'nothing on {host[:80]} is stale' + (f' to {dest[:80]}' if dest else ' from an earlier version')
                                 + ': nothing to acknowledge'), 404
        core.audit(conn(), actor(), 'crypto.ssh_kex.acknowledge', 'ok', host,
                   {'host': host, **({'legacy': dropped} if body.get('legacy') else {'destination': dest, 'dropped': dropped})})
        return jsonify(acknowledged=dropped)

    @web.post('/api/crypto/ssh/probe')
    @login_required
    def api_crypto_ssh_probe():
        """{type, subject}: one host or device, within 5 s. {all: true}: every host and device (the first MAX_PROBE_ALL), in the background,
        PROBE_ALL_POOL at a time and within pqpolicy.PROBE_ALL_DEADLINE: answers 202 at once, and GET /api/crypto/ssh shows its progress
        (probe_all) and the results. A second one while it runs is answered 409 with Retry-After."""
        body = json_body()
        if body.get('all'):
            need('devices.view')
            c = conn()
            targets = [('host', r[0]) for r in c.all('SELECT hostname FROM hosts ORDER BY hostname')] + \
                      [('device', r[0]) for r in c.all('SELECT name FROM network_devices ORDER BY name')]
            took = probe_all['lock'].acquire(blocking=False)
            if not took and probe_all['state'] and not probe_all['state']['running']:
                took = probe_all['lock'].acquire(timeout=5)     # the last one has ended and is letting go of the lock
            if not took:
                return (jsonify(error='a check of every host and device is already running: its results show as they come in', busy=True,
                                probe_all=visible_progress(probe_all['state'], current_user.permissions) or {}), 409,
                    {'Retry-After': str(PROBE_ALL_RETRY)})
            run, who = targets[:MAX_PROBE_ALL], actor()
            state = probe_all['state'] = {'running': True, 'by': who, 'started_at': int(time.time()), 'finished_at': None, 'count': len(run),
                                          'total': len(targets), 'truncated': max(0, len(targets) - len(run)), 'done': 0, 'errors': 0, 'skipped': 0}

            def work():
                failed = None
                try:
                    pqpolicy.probe_many(ctx.db.connect, run, PROBE_ALL_POOL, pqpolicy.PROBE_ALL_DEADLINE, state)
                except Exception as exc:
                    failed = str(exc)[:200]
                    errlog.trace()
                finally:
                    # the audit first, then running False, then the lock: a client that sees it ended finds the audit entry, and its next
                    # Check all is taken (the POST waits the moment it takes to let go of the lock)
                    try:            # whatever happened, the audit says what was checked
                        c2 = ctx.db.connect()
                        try:
                            core.audit(c2, who, 'crypto.ssh_kex.probe', 'failed' if failed else 'ok', None,
                                       {k: state.get(k) for k in ('count', 'total', 'truncated', 'done', 'errors', 'skipped')} | {'error': failed})
                        finally:
                            c2.close()
                    except Exception:
                        errlog.trace()
                    state.update(running=False, finished_at=int(time.time()), **({'error': failed} if failed else {}))
                    probe_all['lock'].release()
            try:
                threading.Thread(target=work, name='sf-kex-probe-all', daemon=True).start()
            except Exception:
                state['running'] = False
                probe_all['lock'].release()
                raise
            return jsonify(started=True, probe_all=visible_progress(state, current_user.permissions)), 202
        t = probe_type(body.get('type'))
        need_view(t, 'Checking')        # its answer is the machine's state, as its GET route, which takes the same view, answers it
        got = pqpolicy.probe_subject(conn(), t, str(body.get('subject') or ''))
        core.audit(conn(), actor(), 'crypto.ssh_kex.probe', 'ok', got['subject'] if t == 'host' else None,
                   {'type': t, 'subject': got['subject'], 'pq': (got.get('offer') or {}).get('pq') or [], 'error': got['probe'].get('error')})
        return jsonify(visible_state(got, current_user.permissions))
