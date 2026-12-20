"""The edge wizard's Finish setup checklist: what is left to do after Save the plan, read from what this controller already knows, so
the wizard and the Edge tab can ask for it every few seconds. Nothing here sends a request anywhere, except check_resource(), which a
person asks for.

status(conn) gathers, from the plans the wizard saved last (setting edge.setup, written by edgedeploy.stage), the answers saved with
them (edge.deploy), the edge controller's last status (edgeconnection's cache) and the deploy engine's groups:

    plans      each saved plan in the order to apply it: not applied, running, done, failed (and cancelled, incomplete, interrupted,
               changed since it ran, or no longer in Changes). Plans are applied in Changes only: nothing here applies one
    exits      each exit of the answers, joined or not, from the nodes the edge controller last reported
    registrar  for each domain whose nameservers are the exits: the NS records and the glue (ns1.<domain> = the first nameserver
               exit's address, ...; one exit is ns1 and ns2 both), and the DS records once the edge controller reports them
    dns        for a resource whose domain's DNS is kept by hand (or not named in the wizard): its records, to the exits' addresses;
               the edge controller's name on the LAN, when its page is published on a LAN address; and what the edge controller
               reports it cannot write itself (dns_by_hand: an exit's sign-in portal on a domain it does not host)
    page       the edge controller's page: its address, the certificate's SHA-256 to compare, the first admin, and how to read the
               one-time code its second-factor registration asks for (the edge controller's admin API does not give it)
    followup   the plan "Edge: the rest, once the exits have joined"
    resource   whether the first resource answers: the last check this controller made (check_resource), with what the edge
               controller reports of it

Each item has a status: done, waiting (on something else: a plan, an exit), action (a person has something to do), unknown (the data
is not there yet; text says what it waits for). Items a person does elsewhere (the registrar, DNS kept by hand, the second factor)
cannot be seen from here: a person marks them done (mark()). No answer names a product."""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time

from . import alerts, edgeconnection, edgedeploy

ITEMS = ('plans', 'exits', 'registrar', 'dns', 'page', 'followup', 'resource')
MARKABLE = ('registrar', 'dns', 'page', 'resource')
STATES = {
    'not-applied': 'Not applied yet: open it in Changes and apply it.',
    'running': 'Being applied now.',
    'done': 'Applied.',
    'failed': 'Its last apply failed: open it in Changes to see why, then apply it again.',
    'cancelled': 'Its last apply was cancelled: apply it again.',
    'incomplete': 'Its last apply left steps for a person to do: open it in Changes.',
    'interrupted': 'Its last apply was cut short when this controller restarted: apply it again.',
    'missing': 'This plan is no longer in Changes: save the edge plan again.',
}
PROBE_TIMEOUT = 6


def _setup(conn) -> dict | None:
    s = alerts.get_setting(conn, edgeconnection.SETUP_KEY)
    return s if isinstance(s, dict) and s.get('plans') else None


def plan_state(conn, plan_id: int, name: str, order: int) -> dict:
    """{id, name, order, state, text, group_id, ran_at}: the plan as it is now. done is this version of it having run on all its hosts,
    or its last apply ending well; an apply of an older version of it does not count."""
    from . import changes
    out = {'id': plan_id, 'name': name, 'order': order, 'group_id': None, 'ran_at': None}
    try:
        plan = changes.get_plan(conn, int(plan_id))
    except (LookupError, ValueError, TypeError):
        return {**out, 'state': 'missing', 'text': STATES['missing']}
    out['name'] = plan.get('name') or name
    out['ran_at'] = plan.get('ran_at')
    row = conn.one("""SELECT group_id, state FROM deploy_groups WHERE kind = 'changes' AND ref = :r AND mode = 'apply' AND digest = :d
                      ORDER BY started_at DESC, group_id DESC LIMIT 1""", {'r': str(plan_id), 'd': changes.plan_hash(plan)})
    if row:
        out['group_id'] = row['group_id']
    if plan.get('ran_at'):
        return {**out, 'state': 'done', 'text': STATES['done']}
    state = {'ok': 'done', None: 'not-applied'}.get(row['state'] if row else None, row['state'] if row else 'not-applied')
    if state not in STATES:
        state = 'failed'
    return {**out, 'state': state, 'text': STATES[state]}


def _item(id_: str, status: str, title: str, text: str, **more) -> dict:
    return {'id': id_, 'status': status, 'title': title, 'text': text, 'marked': False, 'markable': id_ in MARKABLE, **more}


def _plans_item(states: list[dict]) -> dict:
    if not states:
        return _item('plans', 'done', 'Apply the plans in order', 'No plan to apply.', plans=[])
    if all(p['state'] == 'done' for p in states):
        return _item('plans', 'done', 'Apply the plans in order', 'Every plan is applied.', plans=states)
    if any(p['state'] == 'running' for p in states):
        return _item('plans', 'waiting', 'Apply the plans in order', 'A plan is being applied now.', plans=states)
    nxt = next(p for p in states if p['state'] != 'done')
    return _item('plans', 'action', 'Apply the plans in order', f'Next: {nxt["name"]}. {nxt["text"]}', plans=states, next=nxt['id'])


def _exits_item(answers: dict, view: dict, plans_done: bool) -> dict:
    want = [e for e in answers.get('exits') or [] if isinstance(e, dict) and e.get('host')]
    nodes = {n.get('name'): n for n in view.get('nodes') or []}
    rows = [{'name': e['name'], 'host': e['host'], 'address': e.get('address'), 'joined': e['name'] in nodes,
             'last_pull': (nodes.get(e['name']) or {}).get('last_pull')} for e in want]
    title = 'The exits join the edge controller'
    if not rows:
        return _item('exits', 'done', title, 'No exit is in this plan.', exits=rows)
    if not view['status'].get('at'):
        return _item('exits', 'unknown', title, 'The edge controller has not reported its nodes yet: it does once its plan has run.', exits=rows)
    late = [r['name'] for r in rows if not r['joined']]
    if not late:
        return _item('exits', 'done', title, 'Every exit has joined.', exits=rows)
    return _item('exits', 'action' if plans_done else 'waiting', title,
                 f'Not joined yet: {", ".join(late)}. ' + ('The plans have run: look at the exit\'s container on its host, then Read again under Edge.'
                                                           if plans_done else 'They join when their plan is applied.'), exits=rows)


def _rr(name: str, rtype: str, value: str, **more) -> dict:
    return {'name': name, 'type': rtype, 'value': value, 'text': f'{name}. {rtype} {value}' if rtype != 'NS' else f'{name}. NS {value}.', **more}


def _addr_type(a: str) -> str:
    return 'AAAA' if ipaddress.ip_address(a).version == 6 else 'A'


def _reported_ds(data: dict, name: str):
    """The DS records the edge controller reports for a domain, or None when it reports none (an older one, or DNSSEC off there)."""
    for d in data.get('domains') or []:
        if isinstance(d, dict) and d.get('name') == name and d.get('ds'):
            return [str(x) for x in d['ds']]
    return None


def _registrar_item(answers: dict, data: dict) -> dict | None:
    doms = [d for d in answers.get('domains') or [] if d.get('hosting') == 'exits']
    if not doms:
        return None
    addr = {e.get('name'): e.get('address') for e in answers.get('exits') or [] if isinstance(e, dict)}
    out, missing = [], False
    for d in doms:
        hosts = edgedeploy.registrar_ns(d)
        ns = [n for n, _x in hosts]
        glue = []
        for n, x in hosts:
            a = addr.get(x)
            if a:
                glue.append(_rr(n, _addr_type(a), a, exit=x))
            else:
                missing = True
                glue.append({'name': n, 'type': 'A', 'value': None, 'exit': x, 'text': None})
        ds = _reported_ds(data, d['name'])
        out.append({'name': d['name'], 'nameservers': [_rr(d['name'], 'NS', n) for n in ns], 'glue': glue, 'ds': ds,
                    'ds_text': None if ds else 'Not reported by the edge controller: once DNSSEC is turned on for this domain on its page, '
                                               'the page shows the DS records to give the registrar.',
                    'one_server': edgedeploy.one_server_text(d) or None})
    title = 'At the registrar: the nameservers and their glue'
    if missing:
        return _item('registrar', 'unknown', title, 'An exit that is a nameserver has no public address in the plan: save the edge plan again.',
                     domains=out)
    return _item('registrar', 'action', title, 'At each domain\'s registrar, set its nameservers to these names, with these addresses as their glue '
                 '(the registrar may call them child or host records). This controller cannot see the registrar: mark it done once it is.',
                 domains=out)


def _under(name: str, zone: str) -> bool:
    return name == zone or name.endswith('.' + zone)


def _dns_item(answers: dict, data: dict | None = None) -> dict | None:
    r = answers.get('resource') or None
    doms = answers.get('domains') or []
    ctl = answers.get('controller') or {}
    addr = {e.get('name'): e.get('address') for e in answers.get('exits') or [] if isinstance(e, dict)}
    records = []
    if r and r.get('domain'):
        zone = max((d for d in doms if _under(r['domain'], d['name'])), key=lambda d: len(d['name']), default=None)
        if zone is None or zone.get('hosting') == 'manual':
            for x in r.get('exits') or []:
                a = addr.get(x.get('exit'))
                if x.get('role', 'active') == 'active' and a:
                    records.append(_rr(r['domain'], _addr_type(a), a, where='public', of=f'resource {r["name"]}', exit=x['exit']))
    bind = ctl.get('bind')
    if ctl.get('domain') and bind and not ctl.get('adopted'):
        try:
            ip = ipaddress.ip_address(bind)
        except ValueError:
            ip = None
        if ip is not None and not ip.is_loopback and not ip.is_unspecified:
            records.append(_rr(ctl['domain'], _addr_type(bind), bind, where='public' if ip.is_global else 'lan', of='the edge controller\'s page'))
    # what the edge controller reports it cannot put in place itself (an exit's sign-in portal whose domain it does not host)
    seen = {(x['name'], x['type'], x['value']) for x in records}
    for x in (data or {}).get('dns_by_hand') or []:
        if isinstance(x, dict) and x.get('name') and x.get('type') in ('A', 'AAAA') and x.get('value'):
            k = (str(x['name']), x['type'], str(x['value']))
            if k not in seen:
                seen.add(k)
                records.append(_rr(k[0], k[1], k[2], where='public', of=str(x.get('of') or ''), **({'exit': x['exit']} if x.get('exit') else {})))
    if not records:
        return None
    return _item('dns', 'action', 'DNS records to add by hand',
                 'Add these where the domain\'s DNS is kept (records marked lan: on the LAN\'s DNS, or a hosts file on the computers that open the '
                 'page). This controller cannot see that DNS: mark it done once they are there.', records=records)


def _page(conn, answers: dict, row: dict | None) -> dict:
    ctl = answers.get('controller') or {}
    fa = ctl.get('first_admin') if isinstance(ctl.get('first_admin'), dict) else None
    made = alerts.get_setting(conn, edgeconnection.FIRST_ADMIN_KEY)
    made = bool(fa and isinstance(made, dict) and made.get('name') == fa['name'])
    adopted = bool(ctl.get('adopted') or (row or {}).get('how') == 'adopted')
    host = (row or {}).get('host') or ctl.get('host')
    code = {'host': host, 'command': None if adopted else edgedeploy.CODES_COMMAND, 'from_api': False,
            'text': ('The edge controller\'s admin API does not give the one-time code: read it on the edge controller\'s host with `authelia '
                     'codes` in its container' + (' (the command below).' if not adopted else ', as it was installed by hand.'))}
    info = {'url': (row or {}).get('url') or ctl.get('url'), 'admin_url': (row or {}).get('admin_url') or ctl.get('admin_url'),
            'tls_sha256': (row or {}).get('tls_sha256'), 'first_admin': fa['name'] if fa else None, 'first_admin_made': made if fa else None,
            'code': code}
    title = 'Open the edge controller\'s page'
    if not row:
        return _item('page', 'waiting', title, 'Waits for the plan that sets up the edge controller: this controller pins its certificate then.', **info)
    who = (f'Sign in as {fa["name"]}' if fa and made else
           f'{fa["name"]} is made by the edge controller\'s plan; then sign in as {fa["name"]}' if fa else
           'Sign in with an admin of its sign-in service')
    # the address for a person's browser is the page's name (its certificate's and its sign-in cookie's): admin_url is how this
    # controller reaches it, an address of the LAN or of the edge network that a browser may not reach, nor sign in at
    return _item('page', 'action', title, f'Open {info["url"] or "the page at its name"} and check that the certificate\'s SHA-256 is {info["tls_sha256"]}. '
                 f'{who}, and register a second factor: it asks for a one-time code, which the edge controller writes on its host. '
                 'Mark it done once you are signed in.', **info)


def _followup_item(setup: dict, states: list[dict], ready: bool) -> dict | None:
    """ready: the plans before it are applied and every exit has joined. Until then it waits: applied early, its certificates and
    routes steps fail."""
    fid = setup.get('followup')
    p = next((x for x in states if x['id'] == fid), None) if fid else None
    if p is None:
        return None
    title = 'Apply "Edge: the rest, once the exits have joined"'
    what = 'It makes the first resource\'s certificates and routes on its exits.'
    if p['state'] == 'not-applied' and not ready:
        return _item('followup', 'waiting', title, f'Waits until the plans above are applied and every exit has joined. {what} Do not apply it before.',
                     plan=p)
    status = {'done': 'done', 'running': 'waiting'}.get(p['state'], 'action')
    return _item('followup', status, title, p['text'] if p['state'] != 'not-applied' else
                 f'Every exit has joined: open it in Changes and apply it. {what}', plan=p)


def _resource_item(conn, answers: dict, view: dict) -> dict | None:
    r = answers.get('resource') or None
    if not r:
        return None
    rep = next((x for x in view.get('resources') or [] if x.get('name') == r['name']), None)
    reported = {k: rep.get(k) for k in ('exists', 'exit', 'exits', 'public', 'sign_in', 'findings')} if rep else None
    if reported is not None:
        reported['exists'] = True
    chk = alerts.get_setting(conn, edgeconnection.CHECK_KEY)
    chk = chk if isinstance(chk, dict) and chk.get('domain') == r['domain'] else None
    title = f'{r["domain"]} answers'
    more = {'resource': {'name': r['name'], 'domain': r['domain']}, 'reported': reported, 'check': chk, 'can_check': True}
    if chk and chk.get('ok'):
        return _item('resource', 'done', title, chk.get('text') or 'It answered.', **more)
    if chk:
        return _item('resource', 'action', title, chk.get('text') or 'It did not answer.', **more)
    if rep is None:
        return _item('resource', 'waiting', title, 'The edge controller does not report it yet: it is added by the plans, and its certificate by '
                     'the last one.', **more)
    return _item('resource', 'unknown', title, 'The edge controller has it, but does not report whether it answers: Check now asks it from this '
                 'controller.', **more)


def status(conn) -> dict:
    """The checklist: {active, done, saved_at, saved_by, status_at, status_ok, items: [...]}. active is False when the wizard has saved no
    plan (or the edge was removed and forgotten since): then there is nothing to show."""
    setup = _setup(conn)
    answers = alerts.get_setting(conn, edgedeploy.DEPLOY_KEY)
    if not setup or not isinstance(answers, dict):
        return {'active': False, 'done': False, 'items': []}
    view = edgeconnection.view(conn)
    row = edgeconnection.get(conn)
    data = ((edgeconnection.cached(conn) or {}).get('data') or {})
    states = [plan_state(conn, p['id'], p.get('name') or '', i) for i, p in enumerate(setup['plans'], 1)]
    main = [p for p in states if p['id'] != setup.get('followup')]
    main_done = all(p['state'] == 'done' for p in main)
    exits = _exits_item(answers, view, bool(main) and main_done)
    items = [_plans_item(main), exits, _registrar_item(answers, data), _dns_item(answers, data), _page(conn, answers, row),
             _followup_item(setup, states, main_done and exits['status'] == 'done'), _resource_item(conn, answers, view)]
    items = [i for i in items if i is not None]
    marked = set(setup.get('done') or [])
    for i in items:
        if i['markable'] and i['id'] in marked and i['status'] != 'done' and _mark_holds(setup, answers, i):
            i.update(status='done', marked=True)
    return {'active': True, 'done': all(i['status'] == 'done' for i in items), 'saved_at': setup.get('saved_at'), 'saved_by': setup.get('saved_by'),
            'status_at': view['status'].get('at'), 'status_ok': view['status'].get('ok'), 'items': items}


def _marked_what(answers: dict | None, item: str):
    """What a person checked when marking item done, from the answers: the same again after a save, and the mark still holds."""
    a = answers if isinstance(answers, dict) else {}
    ctl = a.get('controller') or {}
    if item == 'registrar':
        reg = _registrar_item(a, {})
        return [(d['name'], [n['value'] for n in d['nameservers']], [(g['name'], g['value']) for g in d['glue']])
                for d in (reg or {}).get('domains') or []]
    if item == 'dns':
        return [(r['name'], r['type'], r['value']) for r in (_dns_item(a) or {}).get('records') or []]
    if item == 'page':
        fa = ctl.get('first_admin') if isinstance(ctl.get('first_admin'), dict) else {}
        return (ctl.get('host'), ctl.get('domain'), ctl.get('port'), bool(ctl.get('adopted')), (fa or {}).get('name'))
    if item == 'resource':
        r = a.get('resource') or {}
        return (r.get('name'), r.get('domain'))
    return None


def _records_of(item: dict | None) -> list[list[str]]:
    return [[str(r['name']), str(r['type']), str(r['value'])] for r in (item or {}).get('records') or []]


def _mark_holds(setup: dict, answers: dict, item: dict) -> bool:
    """Whether a person's mark still covers the item: for dns, only the records there were when it was marked (dns_marked; a mark from
    before that covers the wizard's own records), so a record the edge controller reports later (a sign-in portal) asks again."""
    if item['id'] != 'dns':
        return True
    covered = setup.get('dns_marked')
    if not isinstance(covered, list):
        covered = _records_of(_dns_item(answers))
    return all(r in covered for r in _records_of(item))


def kept_marks(conn, new_answers: dict) -> list[str]:
    """The items marked done by hand that a new save leaves as they were (Add hosts, Move, a save again): their marks stay. Called by
    edgedeploy.stage() before it writes the new answers."""
    setup = alerts.get_setting(conn, edgeconnection.SETUP_KEY)
    old = alerts.get_setting(conn, edgedeploy.DEPLOY_KEY)
    if not isinstance(setup, dict) or not isinstance(old, dict):
        return []
    out = []
    for item in setup.get('done') or []:
        try:
            if item in MARKABLE and _marked_what(old, item) == _marked_what(new_answers, item):
                out.append(item)
        except (KeyError, TypeError, ValueError):
            continue
    return out


def mark(conn, item: str, done: bool, actor: str) -> dict:
    """A person says an item this controller cannot see is done (or not, again)."""
    setup = _setup(conn)
    if not setup:
        raise edgedeploy.DeployError('the edge wizard has saved no plan: there is no checklist')
    if item not in MARKABLE:
        raise edgedeploy.DeployError(f'only {", ".join(MARKABLE)} are marked done by hand: the others follow what this controller sees')
    have = [x for x in setup.get('done') or [] if x != item] + ([item] if done else [])
    more = {}
    if item == 'dns':           # what the person saw: a record that comes later (_mark_holds) is not covered by this mark
        answers = alerts.get_setting(conn, edgedeploy.DEPLOY_KEY)
        data = ((edgeconnection.cached(conn) or {}).get('data') or {})
        more['dns_marked'] = _records_of(_dns_item(answers, data)) if done and isinstance(answers, dict) else None
    alerts.set_setting(conn, edgeconnection.SETUP_KEY, {**setup, 'done': have, **more}, actor)
    return status(conn)


def probe(domain: str, timeout: float = PROBE_TIMEOUT) -> dict:
    """One HTTPS request to https://domain/, its certificate checked as a browser would: {ok, code, error}. Any answer below 500 counts
    (a sign-in page or a refusal is the resource answering); 502 to 504 are an exit up with its target out of reach."""
    from . import tlspeers
    ctx = tlspeers.offer(ssl.create_default_context())
    c = http.client.HTTPSConnection(domain, 443, timeout=timeout, context=ctx)
    try:
        c.request('GET', '/', headers={'User-Agent': 'setup-check', 'Accept': 'text/html'})
        code = c.getresponse().status
    except ssl.SSLCertVerificationError as exc:
        return {'ok': False, 'code': None, 'error': f'its certificate is not trusted ({exc.verify_message or "not valid"}): the last plan makes it'}
    except (OSError, http.client.HTTPException, socket.timeout) as exc:
        return {'ok': False, 'code': None, 'error': f'no answer ({str(exc)[:160] or type(exc).__name__})'}
    finally:
        c.close()
    if code >= 500:
        return {'ok': False, 'code': code, 'error': f'it answers {code}: the exit is up, but the resource\'s target is not reached'}
    return {'ok': True, 'code': code, 'error': None}


PROBE = probe


def check_resource(conn, actor: str) -> dict:
    """Ask the first resource once, from this controller, and keep the answer for the checklist."""
    answers = alerts.get_setting(conn, edgedeploy.DEPLOY_KEY)
    r = (answers or {}).get('resource') if isinstance(answers, dict) else None
    if not r or not r.get('domain') or not edgedeploy.DOMAIN.fullmatch(r['domain']):
        raise edgedeploy.DeployError('the edge plan has no first resource to check')
    got = PROBE(r['domain'])
    text = (f'https://{r["domain"]}/ answered ({got["code"]}), checked from this controller.' if got['ok'] else
            f'https://{r["domain"]}/ from this controller: {got["error"]}. A network that does not loop its own public addresses back (no '
            'hairpin NAT) gives no answer from inside it: try it from outside too.')
    alerts.set_setting(conn, edgeconnection.CHECK_KEY, {'domain': r['domain'], 'ok': got['ok'], 'code': got['code'], 'error': got['error'],
                                                        'text': text, 'at': int(time.time()), 'by': actor}, actor)
    return status(conn)
