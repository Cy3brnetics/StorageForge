"""The setup routes (routes_setup.py): invites made, listed, renewed and revoked by an admin with a fresh second factor; the public invite
page and its link's routes, which need no sign-in and say nothing about a link beyond what the page needs; the web authority's downloads;
the Setup page's state and its request to the signer; the confirmation codes the receiver caught (codecatch.py), on the person's page and
to an admin. What must hold: a full link appears only in the answer that made it; a bad link, spent, expired or revoked, looks the same
as an unknown one; of two password posts one wins; the public routes are rate-limited per client address; a code shows only on the page
of a link whose password was set, or to an admin with a fresh second factor; the link is spent once its person signs in with two
factors; and no log line, audit row or table carries a token or a code."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import os
import re
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import authelia, codecatch, errlog, invites, qrsvg, server, users, webca
from storageforge_index.db import Database
import signin
from signin import COOKIE_VALUE, PROXY, confirm, sign_in

PW = 'a long enough password'
NEW_PW = 'the person chose this one'


def client(web, host: str | None = None, addr: str | None = None):
    """A test client that asks by this name (over https) and from this address."""
    c = web.test_client()
    if host:
        plain = c.open
        c.open = lambda *a, **k: plain(*a, **{'base_url': f'https://{host}', **k})
    if addr:
        c.environ_base['REMOTE_ADDR'] = addr
    return c


class Base(unittest.TestCase):
    with_ca = True

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfsetup-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.where = self.tmp / 'authelia'
        self.where.mkdir()
        authelia.empty_users(self.where)
        self.req = self.tmp / 'tlsreq'
        (self.req / 'public').mkdir(parents=True)
        (self.req / 'requests').mkdir()                 # the signer makes it
        self.state = {'mode': 'self-signed', 'ca_fingerprint': None, 'names': ['sf.test'], 'addresses': [], 'uncovered': [], 'error': None}
        if self.with_ca:
            self.ca, _key = webca.make_authority(['sf.test'], [], 'Lab web')
            (self.req / 'public' / 'ca.crt').write_bytes(self.ca)
            self.state.update(mode='authority', ca_fingerprint=webca.fingerprint(self.ca))
        # what each link carries after a '#' (never sent to the server): the authority's fingerprint, to check the first visit by
        self.frag = re.escape('#ca=' + webca.fingerprint(self.ca).replace(':', '').lower()) if self.with_ca else ''
        (self.req / 'public' / 'state.json').write_text(json.dumps(self.state))
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(self.where), 'STORAGEFORGE_DATA_DIR': str(self.tmp),
                                           'STORAGEFORGE_TLSREQ_DIR': str(self.req)})
        env.start()
        self.addCleanup(env.stop)
        self.said = []                                  # what the app logs, kept here (and checked: no token in it)
        quiet = mock.patch.object(errlog, 'say', side_effect=lambda line, *a, **k: self.said.append(line))
        quiet.start()
        self.addCleanup(quiet.stop)
        for k in ('STORAGEFORGE_AUTH_DOMAIN', 'STORAGEFORGE_AUTH_DOMAINS', 'STORAGEFORGE_TS_DOMAIN'):
            os.environ.pop(k, None)
        self.db = Database(f'sqlite:///{self.tmp}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'root', PW, 'admin')
        users.create(self.conn, 'vera', PW, 'viewer')
        self.web = self.app()

    def app(self):
        return server.create_app(server.App(self.db), 's' * 48)

    def admin(self, fresh=True):
        c = self.web.test_client()
        r = sign_in(c, 'root', fresh=fresh)
        self.assertEqual(r.status_code, 200)
        return c

    def public(self, addr='192.0.2.10', web=None):
        """A browser with no account: no identity header, as the proxy sends the invite routes on."""
        return client(web or self.web, addr=addr)

    def invite(self, *names, role='viewer', **kw):
        got = invites.create(self.conn, self.where, [{'username': n, 'email': '', 'role': role} for n in names], 'test',
                             audit=lambda a, d: None, **kw)
        return [g['token'] for g in got]

    def audit(self, prefix):
        return [(a, o, json.loads(d)) for a, o, d in
                self.conn.all('SELECT action, outcome, detail_json FROM audit_log WHERE action LIKE :p ORDER BY audit_id', {'p': prefix + '%'})]


class AdminRoutes(Base):
    def test_create_gives_each_link_once_and_the_listing_never(self):
        c = self.admin()
        r = c.post('/api/setup/invites', json={'text': 'ana,,viewer\nbob, bob@example.org, operator\nbad name,,viewer', 'days': 2})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        body = r.get_json()
        ok = [x for x in body['results'] if x['ok']]
        self.assertEqual([x['username'] for x in ok], ['ana', 'bob'])
        for x in ok:
            self.assertRegex(x['url'], r'^https://localhost/invite/[A-Za-z0-9_-]{43}' + self.frag + '$')
            self.assertRegex(x['url'], r'#ca=[0-9a-f]{64}$')
            self.assertEqual(x['qr_svg'], qrsvg.svg(x['url']), 'the QR code is of the link with its fingerprint')
        self.assertEqual([e['line'] for e in body['errors']], [3])
        self.assertEqual([a for a, _o, _d in self.audit('invite.create')], ['invite.create', 'invite.create'])
        listing = c.get('/api/setup/invites')
        self.assertEqual(listing.status_code, 200)
        self.assertEqual({p['username']: p['status'] for p in listing.get_json()['people']}, {'ana': 'invited', 'bob': 'invited'})
        text = listing.get_data(as_text=True)
        for x in ok:
            self.assertNotIn(x['url'].rsplit('/', 1)[1].split('#')[0], text)
        self.assertNotIn('/invite/', text)

    def test_the_link_names_the_sign_in_name_and_its_port(self):
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTH_DOMAIN': 'sf.test', 'STORAGEFORGE_HTTPS_PORT': '8443'}):
            web = self.app()
        c = client(web, host='sf.test')
        sign_in(c, 'root', fresh=False)
        c.set_cookie(authelia.COOKIE, COOKIE_VALUE, domain='sf.test')      # the sign-in service's cookie, for the name asked by
        self.assertEqual(confirm(c).status_code, 200)
        r = c.post('/api/setup/invites', json={'text': 'ana,,viewer'})
        self.assertRegex(r.get_json()['results'][0]['url'], r'^https://sf\.test:8443/invite/[A-Za-z0-9_-]{43}' + self.frag + '$')

    def test_writes_need_a_fresh_second_factor_and_reads_do_not(self):
        c = self.admin(fresh=False)
        self.invite('ana')
        for path in ('/api/setup/invites', '/api/setup/invites/ana/renew', '/api/setup/invites/ana/revoke', '/api/setup/tls'):
            r = c.post(path, json={'text': 'zed,,viewer', 'kind': 'reissue'})
            self.assertEqual((path, r.status_code, r.get_json().get('reauth')), (path, 403, True))
        self.assertEqual(c.get('/api/setup/invites').status_code, 200)
        self.assertEqual(c.get('/api/setup/state').status_code, 200)

    def test_a_viewer_may_do_none_of_it(self):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'vera').status_code, 200)
        self.invite('ana')
        for method, path in (('GET', '/api/setup/invites'), ('POST', '/api/setup/invites'), ('POST', '/api/setup/invites/ana/renew'),
                             ('POST', '/api/setup/invites/ana/revoke'), ('GET', '/api/setup/state'), ('POST', '/api/setup/tls')):
            self.assertEqual((path, c.open(path, method=method, json={}).status_code), (path, 403))

    def test_nobody_invites_a_role_that_can_do_more_than_they_can(self):
        users.save_role(self.conn, 'inviter', 'invites people', ['accounts.manage'], 'test', True)
        users.create(self.conn, 'ina', PW, 'inviter')
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'ina').status_code, 200)
        users.save_role(self.conn, 'tiny', 'nothing much', [], 'test', True)
        from signin import groups_for
        groups_for(self.web, 'tiny')
        r = c.post('/api/setup/invites', json={'text': 'adam,,admin\ntim,,tiny'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        res = {x['username']: x for x in r.get_json()['results']}
        self.assertFalse(res['adam']['ok'])
        self.assertIn('admin', res['adam']['reason'])
        self.assertTrue(res['tim']['ok'])
        self.assertNotIn('adam', [u['username'] for u in authelia.list_users(self.where)])
        self.assertIn(('invite.create', 'denied', {'username': 'adam', 'role': 'admin', 'reason': res['adam']['reason']}),
                      self.audit('invite.create'), 'a refused row is audited as every other refusal is')
        r = c.post('/api/setup/invites', json={'text': 'tim,,tiny'})
        self.assertIn(('invite.create', 'denied', {'username': 'tim', 'role': 'tiny', 'reason': r.get_json()['results'][0]['reason']}),
                      self.audit('invite.create'), 'and so is one the invite itself refuses (an account by that name exists)')
        # the same rule for a link that is already there: an admin's invite is not ina's to renew or take back
        self.invite('alma', role='admin')
        for action in ('renew', 'revoke'):
            r = c.post(f'/api/setup/invites/alma/{action}', json={})
            self.assertEqual((action, r.status_code), (action, 403))
            self.assertEqual(r.get_json()['error'], 'the role admin can do things your account cannot')
            self.assertIn((f'invite.{action}', 'denied', {'username': 'alma', 'reason': 'the role admin can do things your account cannot'}),
                          self.audit(f'invite.{action}'))
        self.assertIn('alma', [u['username'] for u in authelia.list_users(self.where)])
        self.assertEqual(c.post('/api/setup/invites/tim/renew', json={}).status_code, 200, 'a role within hers is')

    def test_renew_and_revoke(self):
        old, = self.invite('ana', 'bob')[:1]
        c = self.admin()
        r = c.post('/api/setup/invites/ana/renew', json={'days': 1})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertRegex(r.get_json()['url'], r'^https://localhost/invite/[A-Za-z0-9_-]{43}' + self.frag + '$')
        self.assertEqual(r.get_json()['qr_svg'], qrsvg.svg(r.get_json()['url']))
        self.assertEqual(self.public().get(f'/invite/{old}').status_code, 404)
        new = r.get_json()['url'].rsplit('/', 1)[1].split('#')[0]
        self.assertEqual(self.public('192.0.2.11').get(f'/invite/{new}').status_code, 200)
        r = c.post('/api/setup/invites/bob/revoke', json={})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('bob', [u['username'] for u in authelia.list_users(self.where)])
        self.assertEqual(c.post('/api/setup/invites/bob/revoke', json={}).status_code, 409)
        self.assertEqual(c.post('/api/setup/invites/nobody/renew', json={}).status_code, 409)
        self.assertEqual([a for a, _o, _d in self.audit('invite.re')], ['invite.renew', 'invite.revoke'])

    def test_the_admin_writes_are_rate_limited_per_account(self):
        c = self.admin()
        codes = [c.post('/api/setup/invites', json={'text': f'p{i},,viewer'}).status_code for i in range(8)]
        codes += [c.post('/api/setup/invites/p0/renew', json={}).status_code, c.post('/api/setup/invites/p1/revoke', json={}).status_code]
        self.assertEqual(codes, [200] * 10)
        for path in ('/api/setup/invites', '/api/setup/invites/p2/renew', '/api/setup/invites/p3/revoke'):
            self.assertEqual((path, c.post(path, json={'text': 'zz,,viewer'}).status_code), (path, 429))
        self.assertEqual([c.post('/api/setup/tls', json={'kind': 'reissue'}).status_code for _ in range(7)], [202] * 6 + [429])
        self.assertEqual(len(list((self.req / 'requests').glob('*.json'))), 6)
        users.create(self.conn, 'rita', PW, 'admin')
        other = self.web.test_client()
        self.assertEqual(sign_in(other, 'rita').status_code, 200)
        self.assertEqual(other.post('/api/setup/invites', json={'text': 'q,,viewer'}).status_code, 200, 'another account counts on its own')

    def test_a_refused_length_of_life_is_a_400(self):
        c = self.admin()
        r = c.post('/api/setup/invites', json={'text': 'ana,,viewer', 'days': 31})
        self.assertEqual(r.status_code, 400)
        self.assertIn('30 days', r.get_json()['error'])
        self.assertEqual(authelia.list_users(self.where), [], 'nothing was made')
        self.invite('bob')
        r = c.post('/api/setup/invites/bob/renew', json={'days': 0.01})
        self.assertEqual(r.status_code, 400)
        self.assertIn('1 hour', r.get_json()['error'])

    def test_state_and_the_signer_request(self):
        self.invite('ana', 'bob')
        c = self.admin()
        st = c.get('/api/setup/state').get_json()
        self.assertEqual(st['tls'], self.state)
        self.assertEqual(st['people']['invited'], 2)
        self.assertEqual(st['servers'], {'total': 0, 'scanned': 0})
        self.assertIs(st['dismissed'], False)
        self.assertEqual(st['codes'], 'off', 'no code receiver asked for here')
        with mock.patch.dict(os.environ, {'STORAGEFORGE_CODECATCH': '1'}), mock.patch.object(codecatch, 'RUNNING', None):
            self.assertEqual(c.get('/api/setup/state').get_json()['codes'], 'down', 'asked for and not running: Setup says so')
        r = c.post('/api/setup/tls', json={'kind': 'reissue'})
        self.assertEqual(r.status_code, 202, r.get_data(as_text=True))
        files = list((self.req / 'requests').glob('*.json'))
        self.assertEqual(len(files), 1)
        self.assertEqual(json.loads(files[0].read_text()), {'kind': 'reissue', 'by': 'root'})
        self.assertEqual(r.get_json()['request'], files[0].stem)
        self.assertEqual(self.audit('tls.request')[0][2], {'kind': 'reissue', 'request': files[0].stem})
        self.assertEqual(c.post('/api/setup/tls', json={'kind': 'everything'}).status_code, 400)


class Dismiss(Base):
    """POST /api/setup/dismiss: a person puts their own Setup page away and takes it back; the list keeps everyone else's."""

    def test_each_person_dismisses_only_their_own_and_back(self):
        users.create(self.conn, 'rita', PW, 'admin')
        root, rita = self.admin(fresh=False), self.web.test_client()
        self.assertEqual(sign_in(rita, 'rita', fresh=False).status_code, 200)
        r = root.post('/api/setup/dismiss', json={'dismissed': True})
        self.assertEqual((r.status_code, r.get_json()), (200, {'dismissed': True}), 'no fresh second factor: it is a preference')
        self.assertIs(root.get('/api/setup/state').get_json()['dismissed'], True)
        self.assertIs(rita.get('/api/setup/state').get_json()['dismissed'], False)
        self.assertEqual(rita.post('/api/setup/dismiss', json={'dismissed': True}).status_code, 200)
        stored = lambda: json.loads(self.conn.scalar("SELECT value_json FROM settings WHERE key = 'setup.dismissed'"))
        self.assertEqual(stored(), ['rita', 'root'])
        self.assertEqual(root.post('/api/setup/dismiss', json={'dismissed': False}).status_code, 200)
        self.assertEqual(stored(), ['rita'])
        self.assertIs(root.get('/api/setup/state').get_json()['dismissed'], False)
        self.assertEqual(root.post('/api/setup/dismiss', json={'dismissed': 'yes'}).status_code, 400)
        self.assertEqual(root.post('/api/setup/dismiss', json={'user': 'rita', 'dismissed': False}).status_code, 200)
        self.assertEqual(stored(), ['rita'], 'a name in the body is not read: only the signed-in account is')
        self.assertEqual([(o, d) for _a, o, d in self.audit('setup.dismiss')],
                         [('ok', {'dismissed': True}), ('ok', {'dismissed': True}), ('ok', {'dismissed': False}), ('ok', {'dismissed': False})])

    def test_many_at_once_all_land_in_the_list(self):
        names = [f'adm{i}' for i in range(6)]
        clients = []
        for n in names:
            users.create(self.conn, n, PW, 'admin')
            c = self.web.test_client()
            self.assertEqual(sign_in(c, n, fresh=False).status_code, 200)
            clients.append(c)
        go = threading.Barrier(len(clients))
        codes = []

        def one(c):
            go.wait()
            codes.append(c.post('/api/setup/dismiss', json={'dismissed': True}).status_code)
        threads = [threading.Thread(target=one, args=(c,)) for c in clients]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(codes, [200] * len(names))
        self.assertEqual(json.loads(self.conn.scalar("SELECT value_json FROM settings WHERE key = 'setup.dismissed'")), sorted(names))

    def test_rate_limited_and_not_for_a_viewer(self):
        c = self.admin(fresh=False)
        got = [c.post('/api/setup/dismiss', json={'dismissed': i % 2 == 0}).status_code for i in range(21)]
        self.assertEqual(got, [200] * 20 + [429])
        v = self.web.test_client()
        self.assertEqual(sign_in(v, 'vera').status_code, 200)
        self.assertEqual(v.post('/api/setup/dismiss', json={'dismissed': True}).status_code, 403)

    def test_links_and_the_authority_come_with_a_qr_code(self):
        c = self.admin()
        r = c.post('/api/setup/invites', json={'text': 'ana,,viewer'}).get_json()['results'][0]
        self.assertTrue(r['qr_svg'].startswith('<svg'))
        self.assertEqual(c.post('/api/setup/invites/ana/renew', json={}).get_json()['qr_svg'][:4], '<svg')
        st = c.get('/api/setup/state').get_json()
        self.assertEqual((st['done'], st['finished']), ({'authority': True, 'people': True, 'servers': False}, False))
        self.assertEqual(st['ca_url'], 'https://localhost/ca.crt')
        self.assertTrue(st['ca_qr_svg'].startswith('<svg'))


class PublicPage(Base):
    def test_a_good_link_opens_the_page_and_a_bad_one_the_same_page_as_404(self):
        tok, used, gone = self.invite('ana', 'bob', 'cy')
        invites.set_password(self.conn, self.where, used, NEW_PW)
        invites.finish(self.conn, used)
        invites.revoke(self.conn, 'cy', 'test', where=self.where, audit=lambda a, d: None)
        good = self.public().get(f'/invite/{tok}')
        self.assertEqual(good.status_code, 200)
        self.assertEqual(good.headers['Cache-Control'], 'no-store')
        self.assertEqual(good.headers['Referrer-Policy'], 'no-referrer')
        self.assertIn('id="invite"', good.get_data(as_text=True))
        for i, bad in enumerate(('x' * 43, used, gone, 'short')):
            r = self.public(f'192.0.2.{20 + i}').get(f'/invite/{bad}')
            self.assertEqual(r.status_code, 404, bad)
            self.assertEqual(r.get_data(), good.get_data(), 'the page is the same: it learns the rest from status')
        rows = self.audit('invite.')
        self.assertEqual([(a, o) for a, o, _d in rows], [('invite.view', 'ok')] + [('invite.fail', 'denied')] * 4)
        self.assertEqual(rows[0][2], {'username': 'ana'})
        self.assertNotIn(tok, json.dumps(rows))
        self.assertNotIn(used, json.dumps(rows))

    def test_status_says_the_step_and_nothing_else(self):
        tok, = self.invite('ana', role='admin', offer_device=True)
        st = self.public().get(f'/invite/{tok}/status').get_json()
        self.assertEqual(st, {'step': 'trust', 'ca_fingerprint': webca.fingerprint(self.ca), 'portal_url': 'https://localhost/authelia/',
                              'device': True})
        r = self.public().post(f'/invite/{tok}/password', json={'password': NEW_PW})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(self.public().get(f'/invite/{tok}/status').get_json()['step'], 'factor')
        invites.finish(self.conn, tok)
        self.assertEqual(self.public().get(f'/invite/{tok}/status').get_json(), {'step': 'done'})
        self.assertEqual(self.public().get(f'/invite/{"y" * 43}/status').status_code, 404)

    def test_the_device_step_only_for_a_role_that_may_enrol_a_device(self):
        viewer, = self.invite('vic', offer_device=True)                       # offered, but a viewer may not enrol a device
        admin, = self.invite('ada', role='admin')                             # may, but not offered
        both, = self.invite('bo', role='admin', offer_device=True)
        got = {tok: self.public(f'192.0.2.{40 + i}').get(f'/invite/{tok}/status').get_json()['device']
               for i, tok in enumerate((viewer, admin, both))}
        self.assertEqual(got, {viewer: False, admin: False, both: True})

    def test_the_trust_step_is_skipped_on_the_tailnet_name(self):
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTH_DOMAIN': 'sf.test', 'STORAGEFORGE_TS_DOMAIN': 'box.tail1234.ts.net'}):
            web = self.app()
        tok, = self.invite('ana')
        tail = client(web, host='box.tail1234.ts.net', addr='192.0.2.10')
        st = tail.get(f'/invite/{tok}/status').get_json()
        self.assertEqual(st['step'], 'password')
        self.assertEqual(st['portal_url'], 'https://box.tail1234.ts.net/authelia/')
        lan = client(web, host='sf.test', addr='192.0.2.11')
        self.assertEqual(lan.get(f'/invite/{tok}/status').get_json()['portal_url'], 'https://sf.test:8443/authelia/')
        self.assertEqual(lan.get(f'/invite/{tok}/status').get_json()['step'], 'trust')

    def test_password_rules_are_the_sign_in_services(self):
        tok, = self.invite('ana')
        r = self.public().post(f'/invite/{tok}/password', json={'password': 'short'})
        self.assertEqual(r.status_code, 400)
        with self.assertRaises(authelia.AutheliaError) as want:
            authelia.check_password('short')
        self.assertEqual(r.get_json()['error'], str(want.exception))
        self.assertEqual(self.public().post(f'/invite/{tok}/password', json={}).status_code, 400)
        self.assertEqual(self.public().get(f'/invite/{tok}/status').get_json()['step'], 'trust', 'nothing was set')

    def test_two_password_posts_one_wins(self):
        tok, = self.invite('ana')
        first = self.public().post(f'/invite/{tok}/password', json={'password': NEW_PW})
        second = self.public('192.0.2.11').post(f'/invite/{tok}/password', json={'password': 'somebody else\'s try'})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 404)
        self.assertEqual(second.get_json(), self.public('192.0.2.12').post(f'/invite/{"z" * 43}/password', json={'password': NEW_PW}).get_json())
        self.assertTrue(authelia.check_hash(NEW_PW, authelia._users(self.where)['ana']['password']))
        self.assertEqual([a for a, _o, _d in self.audit('invite.password')], ['invite.password'])

    def test_two_password_posts_racing_past_the_check_one_wins(self):
        """Both requests pass the route's look at the link and set_password's own before either writes: the claim (the conditional
        UPDATE) decides, and the loser's account write never happens."""
        tok, = self.invite('ana')
        real, met, here = invites.check, threading.Barrier(2, timeout=10), threading.local()
        claims = []

        def check(*a, **k):
            row = real(*a, **k)
            here.looks = getattr(here, 'looks', 0) + 1
            if here.looks <= 2:                                # the route's look, then set_password's: both threads wait for the other
                met.wait()
                if here.looks == 2:
                    claims.append(row is not None and row['password_set_at'] is None)
            return row
        pw = {'192.0.2.50': 'the first person typed this', '192.0.2.51': 'the second person typed that'}
        codes = {}

        def post(addr):
            codes[addr] = self.public(addr).post(f'/invite/{tok}/password', json={'password': pw[addr]}).status_code
        with mock.patch.object(invites, 'check', side_effect=check):
            threads = [threading.Thread(target=post, args=(a,)) for a in pw]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30)
        self.assertEqual(sorted(codes.values()), [200, 404], codes)
        self.assertEqual(claims, [True, True], 'both reached the claim with the link still open')
        winner = next(a for a, c in codes.items() if c == 200)
        stored = authelia._users(self.where)['ana']['password']
        self.assertTrue(authelia.check_hash(pw[winner], stored))
        self.assertFalse(authelia.check_hash(next(p for a, p in pw.items() if a != winner), stored))

    def test_a_users_file_that_cannot_be_written_is_a_503_and_the_link_still_works(self):
        tok, = self.invite('ana')
        with mock.patch.object(authelia, 'set_password', side_effect=authelia.AutheliaError('disk full')):
            r = self.public().post(f'/invite/{tok}/password', json={'password': NEW_PW})
        self.assertEqual(r.status_code, 503)
        self.assertIn('still works', r.get_json()['error'])
        fail = self.audit('invite.fail')[-1]
        self.assertEqual((fail[1], fail[2]['why']), ('failed', 'the users file could not be written'))
        self.assertEqual(self.public('192.0.2.11').get(f'/invite/{tok}/status').get_json()['step'], 'trust', 'nothing was set')
        r = self.public('192.0.2.12').post(f'/invite/{tok}/password', json={'password': NEW_PW})
        self.assertEqual(r.status_code, 200, 'the link works again')

    def test_the_public_routes_are_rate_limited_per_address(self):
        c = self.public('192.0.2.30')
        codes = [c.get(f'/invite/{"q" * 43}').status_code for _ in range(5)]
        codes += [c.get(f'/invite/{"q" * 43}/status').status_code for _ in range(3)]
        codes += [c.post(f'/invite/{"q" * 43}/password', json={'password': NEW_PW}).status_code for _ in range(2)]
        self.assertEqual(codes, [404] * 10)
        self.assertEqual(c.get(f'/invite/{"q" * 43}/status').status_code, 429)
        self.assertEqual(c.post(f'/invite/{"q" * 43}/password', json={'password': NEW_PW}).status_code, 429)
        self.assertEqual(self.public('192.0.2.31').get(f'/invite/{"q" * 43}').status_code, 404, 'another address has its own count')
        d = self.public('192.0.2.32')
        self.assertEqual([d.get('/ca.crt').status_code for _ in range(10)], [200] * 10)
        self.assertEqual(d.get('/ca.crt').status_code, 429)

    def test_the_page_assets_need_no_sign_in(self):
        c = self.public()
        for name in ('invite.js', 'i18n.js', 'locales.js', 'style.css', 'tokens.css'):
            self.assertEqual((name, c.get(f'/invite/assets/{name}').status_code), (name, 200))
        self.assertEqual(c.get('/invite/assets/app.js').status_code, 404)

    def test_no_log_line_carries_a_token(self):
        tok, = self.invite('ana')
        said = self.said
        with mock.patch.object(server, 'ACCESS_LOG', 'all'):
            self.public().get(f'/invite/{tok}')
            self.public().get(f'/invite/{tok}/status')
            self.public().post(f'/invite/{tok}/password', json={'password': NEW_PW})
        self.assertTrue(said)
        self.assertTrue(all('/invite/…' in s for s in said), said)
        self.assertNotIn(tok, '\n'.join(said))


class Downloads(Base):
    def test_the_authority_in_each_form(self):
        c = self.public()
        crt = c.get('/ca.crt')
        self.assertEqual((crt.status_code, crt.mimetype, crt.data), (200, 'application/x-x509-ca-cert', self.ca))
        self.assertIn('attachment', crt.headers['Content-Disposition'])
        self.assertEqual(c.get('/ca').data, self.ca)
        want = webca.exports(self.ca, 'Lab web')
        for ext in ('cer', 'mobileconfig'):
            r = c.get(f'/ca.{ext}')
            self.assertEqual((r.status_code, r.mimetype, r.data), (200, want[ext][0], want[ext][1]), ext)
        self.assertEqual(c.get('/ca.pem').status_code, 404)


class NoAuthority(Base):
    with_ca = False

    def test_no_authority_no_download_and_no_trust_step(self):
        self.assertEqual(self.public().get('/ca.crt').status_code, 404)
        tok, = self.invite('ana')
        st = self.public('192.0.2.11').get(f'/invite/{tok}/status').get_json()
        self.assertEqual((st['step'], st['ca_fingerprint']), ('password', None))

    def test_no_authority_no_fingerprint_in_the_link(self):
        r = self.admin().post('/api/setup/invites', json={'text': 'ana,,viewer'})
        self.assertRegex(r.get_json()['results'][0]['url'], r'^https://localhost/invite/[A-Za-z0-9_-]{43}$')



class Codes(Base):
    """The confirmation codes: on the invite page of that account once its password is set through the link, and to an admin."""
    CODE = 'K7Q2M9XA'

    def setUp(self):
        super().setUp()
        codecatch.STORE.clear()
        self.addCleanup(codecatch.STORE.clear)

    def caught(self, name, code=None):
        codecatch.STORE.put(f'{name}@invite.invalid', code or self.CODE, time.time())

    def test_code_shown_only_after_password_set(self):
        ana, bob = self.invite('ana', 'bob')
        c = self.public()
        self.caught('ana')
        r = c.get(f'/invite/{ana}/code')
        self.assertEqual(r.status_code, 404, 'no password set through the link yet: not even that there is a code')
        self.assertNotIn(self.CODE, r.get_data(as_text=True))
        self.assertEqual(c.post(f'/invite/{ana}/password', json={'password': NEW_PW}).status_code, 200)
        self.assertEqual(c.get(f'/invite/{ana}/code').get_json(), {'code': self.CODE})
        self.assertEqual(c.get(f'/invite/{ana}/code').get_json(), {'code': self.CODE}, 'a reload shows it again')
        self.assertEqual(c.post(f'/invite/{bob}/password', json={'password': NEW_PW}).status_code, 200)
        self.assertEqual(c.get(f'/invite/{bob}/code').get_json(), {'code': None}, 'only the code sent to that account')
        self.assertEqual(c.get(f'/invite/{"q" * 43}/code').status_code, 404)
        self.assertEqual(c.get('/invite/short/code').status_code, 404)
        self.assertEqual([d for a, o, d in self.audit('invite.code')], [{'username': 'ana'}], 'once, the first time it is shown')
        invites.finish(self.conn, ana)
        self.assertEqual(c.get(f'/invite/{ana}/code').status_code, 404, 'a spent link shows nothing')
        self.assertIsNone(invites.check(self.conn, ana))

    def test_the_code_route_has_a_limit_of_its_own(self):
        ana, = self.invite('ana')
        c = self.public('192.0.2.40')
        self.assertEqual(c.post(f'/invite/{ana}/password', json={'password': NEW_PW}).status_code, 200)
        got = [c.get(f'/invite/{ana}/code').status_code for _ in range(codecatch.POLL_PER_MINUTE + 1)]
        self.assertEqual(got, [200] * codecatch.POLL_PER_MINUTE + [429])
        self.assertEqual(c.get(f'/invite/{ana}/status').status_code, 200, 'polling for the code never locks the page itself')
        other = self.public('192.0.2.41')
        self.assertEqual(other.get(f'/invite/{ana}/code').status_code, 200, 'per address')

    def test_the_admin_view_takes_a_fresh_second_factor_and_is_audited(self):
        self.invite('ana')
        self.caught('ana')
        stale = self.admin(fresh=False)
        r = stale.get('/api/setup/codes?user=ana')
        self.assertEqual((r.status_code, r.get_json().get('reauth')), (403, True))
        self.assertNotIn(self.CODE, r.get_data(as_text=True))
        c = self.admin()
        self.assertEqual(c.get('/api/setup/codes?user=ana').get_json(), {'username': 'ana', 'code': self.CODE})
        self.assertEqual(c.get('/api/setup/codes?user=nobody').status_code, 404)
        self.assertEqual(c.get('/api/setup/codes').status_code, 400)
        self.assertEqual([(o, d) for a, o, d in self.audit('codes.view')], [('ok', {'username': 'ana', 'shown': True}),
                                                                            ('denied', {'username': 'nobody', 'shown': False})])
        viewer = self.web.test_client()
        self.assertEqual(sign_in(viewer, 'vera').status_code, 200)
        self.assertEqual(viewer.get('/api/setup/codes?user=ana').status_code, 403)
        got = [c.get('/api/setup/codes?user=ana').status_code for _ in range(codecatch.ADMIN_PER_MINUTE)]
        self.assertEqual(got[-1], 429, 'rate-limited')

    def test_the_link_is_spent_once_its_person_signs_in_with_two_factors(self):
        ana, = self.invite('ana', role='viewer')
        c = self.public()
        person = self.web.test_client()
        self.assertEqual(sign_in(person, 'ana', role='viewer', fresh=False).status_code, 200)
        self.assertIsNotNone(invites.check(self.conn, ana), 'no password set through the link: a sign-in does not spend it')
        self.assertEqual(c.post(f'/invite/{ana}/password', json={'password': NEW_PW}).status_code, 200)
        self.assertEqual(c.get(f'/invite/{ana}/status').get_json()['step'], 'factor')
        person = self.web.test_client()
        self.assertEqual(sign_in(person, 'ana', role='viewer', fresh=False).status_code, 200)
        self.assertEqual(person.get('/api/me').status_code, 200)
        self.assertIsNone(invites.check(self.conn, ana))
        self.assertEqual(c.get(f'/invite/{ana}/status').get_json(), {'step': 'done'})
        self.assertEqual([d for a, o, d in self.audit('invite.finish')], [{'username': 'ana'}])

    def test_a_failing_invite_lookup_never_blocks_a_sign_in(self):
        self.invite('ana', role='viewer')
        person = self.web.test_client()
        with mock.patch.object(invites, 'signed_in', side_effect=RuntimeError('database gone')), \
                mock.patch.object(errlog, 'trace') as traced:
            self.assertEqual(sign_in(person, 'ana', role='viewer', fresh=False).status_code, 200)
            r = person.get('/api/me')
        self.assertEqual((r.status_code, r.get_json()['username']), (200, 'ana'))
        self.assertTrue(traced.called)

    def test_codes_are_in_no_log_audit_row_or_table(self):
        ana, = self.invite('ana')
        c = self.public()
        self.assertEqual(c.post(f'/invite/{ana}/password', json={'password': NEW_PW}).status_code, 200)
        self.caught('ana')
        self.assertEqual(c.get(f'/invite/{ana}/code').get_json()['code'], self.CODE)
        self.assertEqual(self.admin().get('/api/setup/codes?user=ana').get_json()['code'], self.CODE)
        self.assertNotIn(self.CODE, '\n'.join(self.said))
        self.conn.close()
        self.assertNotIn(self.CODE.encode(), (self.tmp / 'idx.db').read_bytes())
        for wal in self.tmp.glob('idx.db-*'):
            self.assertNotIn(self.CODE.encode(), wal.read_bytes())
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)


class OwnCode(Base):
    """A person adding a second factor later reads their own confirmation code: /account/code and /api/account/code, which the sign-in
    service lets through with one factor. Only with the proxy's identity headers, never on an app session alone; the code mailed to
    the address the users file has for the person the proxy names, and no one else's; nobody is signed in to the web UI by it."""
    CODE, BENS = 'K7Q2M9XA', 'B3N5C0DE'

    def setUp(self):
        super().setUp()
        codecatch.STORE.clear()
        self.addCleanup(codecatch.STORE.clear)
        authelia.add_user(self.where, 'ana', NEW_PW, ['viewers'], email='ana@example.org')
        authelia.add_user(self.where, 'ben', NEW_PW, ['viewers'], email='ben@example.org')
        seen = mock.patch.object(codecatch, 'SELF_SEEN', codecatch.Seen())
        seen.start()
        self.addCleanup(seen.stop)
        info = mock.patch.dict(signin.USER_INFO, {'has_totp': False, 'has_webauthn': False, 'has_duo': False})
        info.start()
        self.addCleanup(info.stop)
        self.web.config['SF_AUTHELIA_SEND'] = self.authelia_send

    @staticmethod
    def authelia_send(method, url, headers, body):
        """The sign-in service's POST /api/user/info as 4.39.28 answers it: the session's display name (no username), and its factors."""
        signin.CALLS.append((method, url))
        m = re.fullmatch(rf'{authelia.COOKIE}=sess-(\S+)', headers.get('Cookie', ''))
        if method != 'POST' or not url.endswith('/api/user/info') or not m:
            return 401, {'status': 'KO'}, []
        return 200, {'status': 'OK', 'data': {'display_name': m[1], **signin.USER_INFO}}, []

    def proxied(self, name, groups=('viewers',), web=None):
        """A browser the sign-in service let through with one factor: the proxy's identity headers, and its secret."""
        c = (web or self.web).test_client()
        c.environ_base.update(HTTP_REMOTE_USER=name, HTTP_REMOTE_GROUPS=','.join(groups), **PROXY)
        c.set_cookie(authelia.COOKIE, f'sess-{name}')        # the sign-in service's session, which the app asks about the account
        return c

    def test_an_account_with_a_second_factor_is_shown_no_code(self):
        """Authelia mails a code to anyone who asks to elevate, one factor or not, and takes require_second_factor only for an account
        it has a preferences row for. So the app asks it, with the person's own session, whether the account has a second factor:
        then no code, ever, on this page (the person confirms it is them with that factor), and the attempt is audited once per code."""
        codecatch.STORE.put('ana@example.org', self.CODE, time.time())
        for factor in ('has_totp', 'has_webauthn', 'has_duo'):
            with mock.patch.dict(signin.USER_INFO, {factor: True}):
                r = self.proxied('ana').get('/api/account/code')
                self.assertEqual((r.status_code, r.get_json()), (200, {'code': None, 'second_factor': True}), factor)
        self.assertEqual(self.audit('codes.self_view'), [('codes.self_view', 'denied', {'username': 'ana', 'why': 'has a second factor'})])
        self.assertIn(('POST', 'https://authelia:9091/authelia/api/user/info'), signin.CALLS)
        self.assertEqual(self.proxied('ana').get('/api/account/code').get_json(), {'code': self.CODE}, 'no factor: the code')

    def test_an_answer_without_its_factors_shows_no_code(self):
        """An answer that does not say, as booleans, all three kinds of factor (an upgrade that renamed one) is no answer: no code."""
        codecatch.STORE.put('ana@example.org', self.CODE, time.time())
        for change in ({'has_duo': None}, {'has_totp': 'false'}, {'has_webauthn': 0}):
            info = {**signin.USER_INFO, **change}
            info = {k: v for k, v in info.items() if v is not None}
            with mock.patch.dict(signin.USER_INFO, info, clear=True):
                r = self.proxied('ana').get('/api/account/code')
            self.assertEqual(r.status_code, 503, change)
            self.assertNotIn(self.CODE, r.get_data(as_text=True))

    def test_the_session_asked_about_must_be_the_persons_the_proxy_names(self):
        codecatch.STORE.put('ben@example.org', self.BENS, time.time())
        ben = self.proxied('ben')
        ben.set_cookie(authelia.COOKIE, 'sess-ana')            # ana's session (no factor), with the proxy naming ben (who has none either)
        r = ben.get('/api/account/code')
        self.assertEqual(r.status_code, 403)
        self.assertNotIn(self.BENS, r.get_data(as_text=True))
        r = self.proxied('ben').get('/api/account/code', headers={'Remote-Name': 'Ana A.'})
        self.assertEqual(r.status_code, 403, 'the proxy\'s Remote-Name says another person')
        self.assertNotIn(self.BENS, r.get_data(as_text=True))
        two = self.web.test_client(use_cookies=False)          # a jar would write its own Cookie header over this one
        two.environ_base.update(HTTP_REMOTE_USER='ben', HTTP_REMOTE_GROUPS='viewers', **PROXY)
        r = two.get('/api/account/code', headers={'Cookie': f'{authelia.COOKIE}=sess-ben; {authelia.COOKIE}=sess-ana'})
        self.assertEqual(r.status_code, 403, 'two session cookies: which one the sign-in service read is not known')
        self.assertNotIn(self.BENS, r.get_data(as_text=True))
        self.assertEqual([(o, d['why']) for a, o, d in self.audit('codes.self_view')],
                         [('denied', 'the sign-in session is not this account\'s')] * 2 + [('denied', 'more than one sign-in session cookie')])
        self.assertEqual(self.proxied('ben').get('/api/account/code', headers={'Remote-Name': 'ben'}).get_json(), {'code': self.BENS})

    def test_no_word_from_the_sign_in_service_no_code(self):
        codecatch.STORE.put('ana@example.org', self.CODE, time.time())
        self.web.config['SF_AUTHELIA_SEND'] = lambda *a: (502, {}, [])
        r = self.proxied('ana').get('/api/account/code')
        self.assertEqual(r.status_code, 503)
        self.assertNotIn(self.CODE, r.get_data(as_text=True))
        c = self.proxied('ana')
        c.delete_cookie(authelia.COOKIE)
        r = c.get('/api/account/code')
        self.assertEqual(r.status_code, 401, 'no session at the sign-in service to ask about')
        self.assertNotIn(self.CODE, r.get_data(as_text=True))

    def test_code_only_for_self(self):
        codecatch.STORE.put('ana@example.org', self.CODE, time.time())
        ben = self.proxied('ben')
        r = ben.get('/api/account/code')
        self.assertEqual((r.status_code, r.get_json()), (200, {'code': None}), 'ben never gets ana\'s code')
        self.assertEqual(r.headers['Cache-Control'], 'no-store')
        self.assertEqual(self.proxied('ana').get('/api/account/code').get_json(), {'code': self.CODE})
        codecatch.STORE.put('ben@example.org', self.BENS, time.time())
        self.assertEqual(ben.get('/api/account/code').get_json(), {'code': self.BENS})
        self.assertEqual(self.proxied('ana').get('/api/account/code').get_json(), {'code': self.CODE})
        # matched by the users file's address for that name, not by what a header says the address is
        r = self.proxied('ben').get('/api/account/code', headers={'Remote-Email': 'ana@example.org'})
        self.assertEqual(r.get_json(), {'code': self.BENS})
        self.assertEqual(self.proxied('nobody-here').get('/api/account/code').get_json(), {'code': None}, 'no such account: no code')

    def test_identity_headers_only_from_proxy(self):
        codecatch.STORE.put('ana@example.org', self.CODE, time.time())
        for path in ('/api/account/code', '/account/code'):
            r = self.public().get(path)
            self.assertEqual(r.status_code, 401, f'{path}: no identity headers, nobody')
            self.assertNotIn(self.CODE, r.get_data(as_text=True))
            spoofed = self.web.test_client()
            r = spoofed.get(path, headers={'Remote-User': 'ana', 'Remote-Groups': 'viewers'}, environ_base={'REMOTE_ADDR': '192.0.2.5'})
            self.assertEqual(r.status_code, 403, f'{path}: identity headers from an address that is not the proxy')
            self.assertNotIn(self.CODE, r.get_data(as_text=True))
            r = self.web.test_client().get(path, headers={'Remote-User': 'ana', 'Remote-Groups': 'viewers'})
            self.assertEqual(r.status_code, 403, f'{path}: from the proxy\'s address without its secret')
        # an app session alone: a person signed in with both factors, whose browser then comes without the proxy's word
        c = self.web.test_client()
        self.assertEqual(sign_in(c, 'ana', role='viewer', fresh=False).status_code, 200)
        for k in ('HTTP_REMOTE_USER', 'HTTP_REMOTE_GROUPS'):
            c.environ_base.pop(k)
        self.assertEqual(c.get('/api/account/code').status_code, 401)
        self.assertEqual(c.get('/account/code').status_code, 401)
        # a person in no group that gives a role, or turned off here: refused, and said in the audit log
        self.assertEqual(self.proxied('ana', groups=('nobody',)).get('/api/account/code').status_code, 403)
        self.conn.execute("UPDATE users SET disabled_at = 1 WHERE username = 'ana'")
        self.assertEqual(self.proxied('ana').get('/api/account/code').status_code, 403)
        self.assertEqual([o for a, o, d in self.audit('codes.self_view')], ['denied', 'denied'])

    def test_a_one_factor_request_signs_nobody_in_and_spends_no_link(self):
        cara, = self.invite('cara')
        self.assertEqual(self.public().post(f'/invite/{cara}/password', json={'password': NEW_PW}).status_code, 200)
        for path in ('/api/account/code', '/account/code'):
            self.assertEqual(self.proxied('cara').get(path).status_code, 200, path)
        self.assertIsNotNone(invites.check(self.conn, cara), 'one factor: the link is spent only past two')
        self.assertEqual(self.audit('web.login'), [])
        self.assertIsNone(self.conn.scalar("SELECT user_id FROM users WHERE username = 'cara'"), 'no account row from one factor')

    def test_shown_audited_once_without_the_code_and_limited_per_person(self):
        codecatch.STORE.put('ana@example.org', self.CODE, time.time())
        ana = self.proxied('ana')
        got = [ana.get('/api/account/code').status_code for _ in range(codecatch.POLL_PER_MINUTE + 1)]
        self.assertEqual(got, [200] * codecatch.POLL_PER_MINUTE + [429])
        self.assertEqual(self.proxied('ben').get('/api/account/code').status_code, 200, 'per person, not per address')
        self.assertEqual(self.audit('codes.self_view'), [('codes.self_view', 'ok', {'username': 'ana'})], 'once for each code')
        self.assertNotIn(self.CODE, '\n'.join(self.said))
        self.assertNotIn(self.CODE, json.dumps(self.conn.all('SELECT * FROM audit_log')))

    def test_nothing_holds_a_code_past_its_expiry(self):
        start = time.time()
        codecatch.STORE.put('ana@example.org', self.CODE, start)
        ana = self.proxied('ana')
        self.assertEqual(ana.get('/api/account/code').get_json(), {'code': self.CODE})
        self.assertEqual(len(codecatch.SELF_SEEN), 1)
        later = start + codecatch.TTL + 1
        with mock.patch('time.time', return_value=later):
            self.assertEqual(ana.get('/api/account/code').get_json(), {'code': None}, 'Authelia\'s 5 minutes are over')
            codecatch.SELF_SEEN.forget(later)
            self.assertEqual(len(codecatch.SELF_SEEN), 0, 'not even a hash of it is kept')
            codecatch.STORE.put('ana@example.org', self.CODE, later)        # the same eight characters, mailed again
            self.assertEqual(ana.get('/api/account/code').get_json(), {'code': self.CODE})
        self.assertEqual([o for a, o, d in self.audit('codes.self_view')], ['ok', 'ok'], 'a new mail: shown, and audited, again')

    def test_the_page_is_limited_per_person_too(self):
        ana = self.proxied('ana')
        got = [ana.get('/account/code').status_code for _ in range(codecatch.POLL_PER_MINUTE + 1)]
        self.assertEqual(got, [200] * codecatch.POLL_PER_MINUTE + [429])
        self.assertEqual(self.proxied('ben').get('/account/code').status_code, 200, 'per person')
        self.assertEqual(ana.get('/api/account/code').status_code, 200, 'the page\'s own budget: the code still answers')
        refused = self.proxied('nobody-here', groups=('nobody',))
        got = [refused.get('/account/code').status_code for _ in range(codecatch.POLL_PER_MINUTE + 5)]
        self.assertEqual(got[-1], 429)
        self.assertEqual(len(self.audit('codes.self_view')), codecatch.POLL_PER_MINUTE, 'a refusal past the limit writes no row')

    def test_a_name_in_a_header_not_from_the_proxy_uses_up_no_ones_limit(self):
        spoofer = self.web.test_client()
        for _ in range(codecatch.POLL_PER_MINUTE + 1):
            spoofer.get('/api/account/code', headers={'Remote-User': 'ana', 'Remote-Groups': 'viewers'}, environ_base={'REMOTE_ADDR': '192.0.2.5'})
        self.assertEqual(self.proxied('ana').get('/api/account/code').status_code, 200)

    def test_the_page_says_what_to_do_and_needs_only_public_assets(self):
        r = self.proxied('ana').get('/account/code')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers['Cache-Control'], 'no-store')
        page = r.get_data(as_text=True)
        self.assertIn('data-i18n="mycode.lede"', page)
        assets = re.findall(r'(?:src|href)="([^"]+)"', page)
        self.assertTrue(assets)
        for path in assets:
            self.assertTrue(path.startswith('/invite/assets/'), f'{path}: the sign-in service lets one factor through to nothing else')
            self.assertEqual(self.public().get(path).status_code, 200, path)
        words = json.loads((Path(server.__file__).with_name('static') / 'locales' / 'en.json').read_text())
        self.assertIn('portal', words['mycode.lede'])


if __name__ == '__main__':
    unittest.main()
