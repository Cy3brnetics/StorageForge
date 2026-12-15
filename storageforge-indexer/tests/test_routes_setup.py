"""The setup routes (routes_setup.py): invites made, listed, renewed and revoked by an admin with a fresh second factor; the public invite
page and its link's routes, which need no sign-in and say nothing about a link beyond what the page needs; the web authority's downloads;
the Setup page's state and its request to the signer. What must hold: a full link appears only in the answer that made it; a bad link,
spent, expired or revoked, looks the same as an unknown one; of two password posts one wins; the public routes are rate-limited per
client address; and no log line carries a token."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import authelia, errlog, invites, server, users, webca
from storageforge_index.db import Database
from signin import COOKIE_VALUE, confirm, sign_in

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
            self.assertRegex(x['url'], r'^https://localhost/invite/[A-Za-z0-9_-]{43}$')
        self.assertEqual([e['line'] for e in body['errors']], [3])
        self.assertEqual([a for a, _o, _d in self.audit('invite.create')], ['invite.create', 'invite.create'])
        listing = c.get('/api/setup/invites')
        self.assertEqual(listing.status_code, 200)
        self.assertEqual({p['username']: p['status'] for p in listing.get_json()['people']}, {'ana': 'invited', 'bob': 'invited'})
        text = listing.get_data(as_text=True)
        for x in ok:
            self.assertNotIn(x['url'].rsplit('/', 1)[1], text)
        self.assertNotIn('/invite/', text)

    def test_the_link_names_the_sign_in_name_and_its_port(self):
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTH_DOMAIN': 'sf.test', 'STORAGEFORGE_HTTPS_PORT': '8443'}):
            web = self.app()
        c = client(web, host='sf.test')
        sign_in(c, 'root', fresh=False)
        c.set_cookie(authelia.COOKIE, COOKIE_VALUE, domain='sf.test')      # the sign-in service's cookie, for the name asked by
        self.assertEqual(confirm(c).status_code, 200)
        r = c.post('/api/setup/invites', json={'text': 'ana,,viewer'})
        self.assertRegex(r.get_json()['results'][0]['url'], r'^https://sf\.test:8443/invite/[A-Za-z0-9_-]{43}$')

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

    def test_renew_and_revoke(self):
        old, = self.invite('ana', 'bob')[:1]
        c = self.admin()
        r = c.post('/api/setup/invites/ana/renew', json={'days': 1})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertRegex(r.get_json()['url'], r'^https://localhost/invite/[A-Za-z0-9_-]{43}$')
        self.assertEqual(self.public().get(f'/invite/{old}').status_code, 404)
        new = r.get_json()['url'].rsplit('/', 1)[1]
        self.assertEqual(self.public('192.0.2.11').get(f'/invite/{new}').status_code, 200)
        r = c.post('/api/setup/invites/bob/revoke', json={})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('bob', [u['username'] for u in authelia.list_users(self.where)])
        self.assertEqual(c.post('/api/setup/invites/bob/revoke', json={}).status_code, 409)
        self.assertEqual(c.post('/api/setup/invites/nobody/renew', json={}).status_code, 409)
        self.assertEqual([a for a, _o, _d in self.audit('invite.re')], ['invite.renew', 'invite.revoke'])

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
        r = c.post('/api/setup/tls', json={'kind': 'reissue'})
        self.assertEqual(r.status_code, 202, r.get_data(as_text=True))
        files = list((self.req / 'requests').glob('*.json'))
        self.assertEqual(len(files), 1)
        self.assertEqual(json.loads(files[0].read_text()), {'kind': 'reissue', 'by': 'root'})
        self.assertEqual(r.get_json()['request'], files[0].stem)
        self.assertEqual(self.audit('tls.request')[0][2], {'kind': 'reissue', 'request': files[0].stem})
        self.assertEqual(c.post('/api/setup/tls', json={'kind': 'everything'}).status_code, 400)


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
        tok, = self.invite('ana', offer_device=True)
        st = self.public().get(f'/invite/{tok}/status').get_json()
        self.assertEqual(st, {'step': 'trust', 'ca_fingerprint': webca.fingerprint(self.ca), 'portal_url': 'https://localhost/authelia/',
                              'device': True})
        r = self.public().post(f'/invite/{tok}/password', json={'password': NEW_PW})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(self.public().get(f'/invite/{tok}/status').get_json()['step'], 'factor')
        invites.finish(self.conn, tok)
        self.assertEqual(self.public().get(f'/invite/{tok}/status').get_json(), {'step': 'done'})
        self.assertEqual(self.public().get(f'/invite/{"y" * 43}/status').status_code, 404)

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


if __name__ == '__main__':
    unittest.main()
