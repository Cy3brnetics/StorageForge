"""Invites (invites.py): people made in bulk, each with a one-time link. What must hold: a pasted list is checked line by line and nothing is
half made; only the hash of a token is stored; the account is locked until the password is set, and of two password requests one wins;
expired, revoked and replaced links fail alike; an address belongs to one account."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import io
import contextlib
import os
import re
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import yaml

from storageforge_index import authelia, cli, identity, invites
from storageforge_index.db import Database
from storageforge_index.vault import AuditLog

PW = 'a long enough password'


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfinv-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.where = self.tmp / 'authelia'
        self.where.mkdir()
        authelia.empty_users(self.where)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(self.where), 'STORAGEFORGE_DATA_DIR': str(self.tmp)})
        env.start()
        self.addCleanup(env.stop)
        self.db = Database(f'sqlite:///{self.tmp}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def audit(self, action, detail):
        AuditLog(self.db, self.conn, None).append('admin', action, 'ok', None, None, detail)

    def make(self, *names, role='viewer', **kw):
        return invites.create(self.conn, self.where, [{'username': n, 'email': '', 'role': role} for n in names], 'admin', audit=self.audit, **kw)

    def revoke(self, name):
        return invites.revoke(self.conn, name, 'admin', where=self.where, audit=self.audit)

    def renew(self, name, days=2):
        return invites.renew(self.conn, name, 'admin', days, where=self.where, audit=self.audit)

    def user(self, name):
        return authelia._users(self.where)[name]


class Parsing(Base):
    def test_bulk_rows_are_checked_one_by_one(self):
        authelia.add_user(self.where, 'carol', PW, ['viewers'])
        text = '\n'.join(['name, email, role', '', 'alice, alice@example.org, viewer', 'bob,,operator', 'alice,,viewer', 'carol,,viewer',
                          'dave,,wizard', 'erin, not-an-email, viewer', 'bad name,,viewer', '   ', 'frank,,viewer'])
        rows, errors = invites.parse_rows(text)
        self.assertEqual([r['username'] for r in rows], ['alice', 'bob', 'carol', 'dave', 'frank'])
        by_line = {e['line']: e['reason'] for e in errors}
        self.assertIn('earlier line', by_line[5])
        self.assertIn('not an email', by_line[8])
        self.assertIn('a name is', by_line[9])
        done = invites.create(self.conn, self.where, rows, 'admin', audit=self.audit)
        ok = {d['username'] for d in done if d['ok']}
        self.assertEqual(ok, {'alice', 'bob', 'frank'})
        why = {d['username']: d['reason'] for d in done if not d['ok']}
        self.assertIn('account carol already', why['carol'])
        self.assertEqual(why['dave'], 'no group maps to this role')
        # nothing half made: only the three exist beside carol, in the file and in the table
        self.assertEqual(sorted(authelia._users(self.where)), ['alice', 'bob', 'carol', 'frank'])
        self.assertEqual({i['username'] for i in invites.listing(self.conn)}, {'alice', 'bob', 'frank'})
        self.assertEqual(self.user('bob')['groups'], ['operators'])

    def test_more_than_200_rows_are_all_refused(self):
        rows, errors = invites.parse_rows('\n'.join(f'user{i},,viewer' for i in range(201)))
        self.assertEqual(rows, [])
        self.assertEqual(len(errors), 1)
        rows, errors = invites.parse_rows('\n'.join(f'user{i},,viewer' for i in range(200)))
        self.assertEqual((len(rows), errors), (200, []))

    def test_an_address_belongs_to_one_account(self):
        got = invites.create(self.conn, self.where, [{'username': 'a', 'email': 'x@example.org', 'role': 'viewer'},
                                                     {'username': 'b', 'email': 'X@example.org', 'role': 'viewer'},
                                                     {'username': 'c', 'email': '', 'role': 'viewer'}], 'admin', audit=self.audit)
        self.assertEqual([d['ok'] for d in got], [True, False, True])
        self.assertIn('another account', got[1]['reason'])
        self.assertEqual(self.user('c')['email'], 'c@invite.invalid')
        self.assertNotIn('b', authelia._users(self.where))

    def test_days_bounds(self):
        self.assertTrue(self.make('a', days=1 / 24)[0]['ok'])
        for bad in (0.04 / 24, 31, 0, -1, 'x'):
            with self.assertRaises(invites.InviteError, msg=str(bad)):
                self.make('b', days=bad)
        self.assertNotIn('b', authelia._users(self.where))
        self.assertTrue(self.make('c', days=30)[0]['ok'])

    def test_a_failed_row_leaves_no_account(self):
        with mock.patch.object(invites, '_insert', side_effect=RuntimeError('disk full')):
            got = self.make('a')
        self.assertFalse(got[0]['ok'])
        self.assertEqual(authelia._users(self.where), {})
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM account_invites'), 0)


class Links(Base):
    def test_token_is_stored_hashed(self):
        token = self.make('alice')[0]['token']
        self.assertEqual(len(token), 43)
        rows = self.conn.dicts('SELECT * FROM account_invites')
        self.assertEqual(len(rows), 1)
        self.assertFalse(any(token in str(v) for v in rows[0].values()))
        self.assertEqual(len(rows[0]['token_sha256']), 64)
        self.assertNotIn(token, str(invites.listing(self.conn)))
        self.assertEqual(invites.url_path(token), f'/invite/{token}')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'invite.create'"), 1)
        self.assertNotIn(token, str(self.conn.all('SELECT detail_json FROM audit_log')))

    def test_locked_until_password_set(self):
        token = self.make('alice')[0]['token']
        locked = self.user('alice')['password']
        self.assertTrue(locked.startswith('$argon2id$'))
        self.assertFalse(authelia.check_hash(PW, locked))
        self.assertEqual(invites.set_password(self.conn, self.where, token, PW), 'alice')
        self.assertTrue(authelia.check_hash(PW, self.user('alice')['password']))
        self.assertIsNotNone(invites.check(self.conn, token), 'the link stays open until the second factor is registered')
        self.assertEqual(invites.listing(self.conn)[0]['status'], 'invited')
        self.assertTrue(invites.finish(self.conn, token))
        self.assertIsNone(invites.check(self.conn, token))
        self.assertEqual(invites.listing(self.conn)[0]['status'], 'joined')
        self.assertFalse(invites.finish(self.conn, token))

    def test_a_weak_password_claims_nothing(self):
        token = self.make('alice')[0]['token']
        with self.assertRaises(invites.InviteError):
            invites.set_password(self.conn, self.where, token, 'short')
        self.assertIsNone(self.conn.scalar('SELECT password_set_at FROM account_invites'))
        self.assertEqual(invites.set_password(self.conn, self.where, token, PW), 'alice')

    def test_two_password_posts_one_wins(self):
        token = self.make('alice')[0]['token']
        invites.set_password(self.conn, self.where, token, PW)
        with self.assertRaises(invites.InviteError):
            invites.set_password(self.conn, self.where, token, PW + ' other')
        self.assertTrue(authelia.check_hash(PW, self.user('alice')['password']))
        # the claim itself is one conditional UPDATE: a second one on the same row changes nothing
        again = self.conn.execute('UPDATE account_invites SET password_set_at = 1 WHERE id = 1 AND password_set_at IS NULL')
        self.assertEqual(again.rowcount, 0)

    def test_expired_and_revoked_links_fail(self):
        a, b = (d['token'] for d in self.make('alice', 'bob', days=1))
        soon = int(__import__('time').time()) + 2 * 86400
        self.assertIsNone(invites.check(self.conn, a, now=soon))
        with self.assertRaises(invites.InviteError):
            invites.set_password(self.conn, self.where, a, PW, now=soon)
        self.assertEqual({r['username']: r['status'] for r in invites.listing(self.conn, now=soon)}, {'alice': 'expired', 'bob': 'expired'})
        self.revoke('bob')
        self.assertIsNone(invites.check(self.conn, b))
        self.assertNotIn('bob', authelia._users(self.where))
        self.assertIsNone(invites.check(self.conn, 'nonsense'))
        self.assertEqual(self.user('alice')['password'][:9], '$argon2id', 'still locked')
        self.assertFalse(authelia.check_hash(PW, self.user('alice')['password']))

    def test_renew_revokes_old(self):
        old = self.make('alice')[0]['token']
        new = self.renew('alice')
        self.assertNotEqual(new['token'], old)
        self.assertIsNone(invites.check(self.conn, old))
        self.assertIsNotNone(invites.check(self.conn, new['token']))
        self.assertEqual(len(invites.listing(self.conn)), 1)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM account_invites WHERE revoked_at IS NULL"), 1)
        invites.set_password(self.conn, self.where, new['token'], PW)
        invites.finish(self.conn, new['token'])
        with self.assertRaises(invites.InviteError):
            self.renew('alice')
        with self.assertRaises(invites.InviteError):
            self.renew('nobody')
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'invite.%' ORDER BY audit_id")]
        self.assertEqual(actions, ['invite.create', 'invite.renew'])

    def test_inviting_a_name_again_takes_the_earlier_links_back(self):
        old = self.make('alice')[0]['token']
        authelia.remove_user(self.where, 'alice')          # the account went, the row stayed open
        new = self.make('alice')[0]['token']
        self.assertIsNone(invites.check(self.conn, old))
        with self.assertRaises(invites.InviteError):
            invites.set_password(self.conn, self.where, old, PW)
        self.assertFalse(authelia.check_hash(PW, self.user('alice')['password']))
        self.assertEqual(invites.set_password(self.conn, self.where, new, PW), 'alice')

    def real_alice_after_revoke(self):
        self.make('alice')
        self.revoke('alice')
        self.assertNotIn('alice', authelia._users(self.where))
        authelia.add_user(self.where, 'alice', PW, ['viewers'])        # a real account of the same name
        return self.user('alice')['password']

    def test_revoke_then_a_real_account_then_renew_or_revoke_touches_nothing(self):
        real = self.real_alice_after_revoke()
        for act in (lambda: self.renew('alice'), lambda: self.revoke('alice')):
            with self.assertRaises(invites.InviteError):
                act()
        self.assertEqual(self.user('alice')['password'], real)

    def test_a_person_who_set_a_password_is_never_locked_or_removed(self):
        token = self.make('alice')[0]['token']
        invites.set_password(self.conn, self.where, token, PW)
        mine = self.user('alice')['password']
        for act in (lambda: self.renew('alice'), lambda: self.revoke('alice')):
            with self.assertRaises(invites.InviteError):
                act()
        self.assertEqual(self.user('alice')['password'], mine)
        self.assertIsNotNone(invites.check(self.conn, token))

    def test_revoke_all_takes_every_open_link_back_and_removes_only_the_unused_accounts(self):
        alice, bob, carl = (self.make(n)[0]['token'] for n in ('alice', 'bob', 'carl'))
        dora = self.make('dora')[0]['token']
        invites.set_password(self.conn, self.where, bob, PW)                     # bob has a password now: his account is his
        bobs = self.user('bob')['password']
        invites.set_password(self.conn, self.where, dora, PW)
        invites.finish(self.conn, dora)                                         # dora joined: her link is spent, not open
        authelia.remove_user(self.where, 'carl')
        authelia.add_user(self.where, 'carl', PW, ['viewers'])                  # carl's account was replaced behind the link
        carls = self.user('carl')['password']
        self.assertEqual(invites.open_count(self.conn), 3)
        got = invites.revoke_all(self.conn, self.where)
        self.assertEqual(got, {'revoked': 3, 'removed': ['alice']})
        self.assertEqual(invites.open_count(self.conn), 0)
        names = [u['username'] for u in authelia.list_users(self.where)]
        self.assertNotIn('alice', names)
        self.assertEqual((self.user('bob')['password'], self.user('carl')['password']), (bobs, carls), 'a password set is never removed')
        self.assertIn('dora', names)
        for token in (alice, bob, carl):
            self.assertIsNone(invites.check(self.conn, token))
        self.assertEqual(invites.revoke_all(self.conn, self.where), {'revoked': 0, 'removed': []})

    def test_revoke_all_with_no_sign_in_folder_still_takes_the_links_back(self):
        self.make('alice')
        got = invites.revoke_all(self.conn, self.tmp / 'nowhere')
        self.assertEqual(got, {'revoked': 1, 'removed': []})

    def test_an_account_replaced_behind_an_open_invite_is_left_alone(self):
        token = self.make('alice')[0]['token']
        authelia.remove_user(self.where, 'alice')
        authelia.add_user(self.where, 'alice', PW, ['viewers'])
        real = self.user('alice')['password']
        with self.assertRaises(invites.InviteError):
            invites.set_password(self.conn, self.where, token, 'another long password')
        with self.assertRaises(invites.InviteError):
            self.revoke('alice')
        self.assertEqual(self.user('alice')['password'], real)


class Races(Base):
    def test_two_password_posts_race_and_one_wins(self):
        token = self.make('alice')[0]['token']
        conns = [self.db.connect() for _ in range(2)]
        for c in conns:
            self.addCleanup(c.close)
        gate, results = threading.Barrier(2), []

        def post(c, pw):
            gate.wait()
            try:
                results.append((pw, invites.set_password(c, self.where, token, pw)))
            except invites.InviteError as exc:
                results.append((pw, exc))
        pws = [PW + ' one', PW + ' two']
        ts = [threading.Thread(target=post, args=(c, pw)) for c, pw in zip(conns, pws)]
        [t.start() for t in ts]
        [t.join(60) for t in ts]
        won = [pw for pw, r in results if r == 'alice']
        self.assertEqual(len(results), 2)
        self.assertEqual(len(won), 1, results)
        self.assertEqual(sum(isinstance(r, invites.InviteError) for _, r in results), 1)
        self.assertTrue(authelia.check_hash(won[0], self.user('alice')['password']))

    def test_concurrent_writes_to_the_users_file_lose_nothing(self):
        names = [f'p{i}' for i in range(12)]
        for n in names:
            authelia.add_user(self.where, n, None, ['viewers'], password_hash=authelia.locked_hash())
        errors = []

        def setpw(n):
            try:
                authelia.set_password(self.where, n, PW + n)
            except Exception as exc:
                errors.append(exc)

        def add(n):
            try:
                authelia.add_user(self.where, n, None, ['viewers'], password_hash=authelia.locked_hash())
            except Exception as exc:
                errors.append(exc)
        ts = [threading.Thread(target=setpw, args=(n,)) for n in names] + [threading.Thread(target=add, args=(f'new{i}',)) for i in range(12)]
        [t.start() for t in ts]
        [t.join(120) for t in ts]
        self.assertEqual(errors, [])
        users = authelia._users(self.where)
        self.assertEqual(len(users), 24)
        for n in names:
            self.assertTrue(authelia.check_hash(PW + n, users[n]['password']), n)


class Cli(Base):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(['--db', self.db.url, *args])
        return code, out.getvalue(), err.getvalue()

    def test_setup_invite_prints_the_link(self):
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTH_DOMAIN': 'sf.home.lan', 'STORAGEFORGE_HTTPS_PORT': '8443'}):
            code, out, err = self.run_cli('setup', 'invite', 'alice', '--role', 'operator', '--email', 'a@example.org', '--days', '2')
        self.assertEqual(code, 0, err)
        path = next(w for w in out.split() if w.startswith('/invite/'))
        self.assertIn(f'https://sf.home.lan:8443{path}', out)
        self.assertEqual(self.user('alice')['email'], 'a@example.org')
        self.assertIsNotNone(invites.check(self.conn, path.rsplit('/', 1)[1]))
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'invite.create'"), 1)

    def test_setup_invite_link_carries_the_authority_s_fingerprint_once_there_is_one(self):
        from storageforge_index import qrsvg, webca
        req = self.tmp / 'tlsreq'
        (req / 'public').mkdir(parents=True)
        ca, _key = webca.make_authority(['sf.home.lan'], [], 'Lab web')
        (req / 'public' / 'ca.crt').write_bytes(ca)
        frag = '#ca=' + webca.fingerprint(ca).replace(':', '').lower()
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTH_DOMAIN': 'sf.home.lan', 'STORAGEFORGE_HTTPS_PORT': '443',
                                          'STORAGEFORGE_TLSREQ_DIR': str(req)}):
            code, out, err = self.run_cli('setup', 'invite', 'alice', '--role', 'admin', '--qr')
        self.assertEqual(code, 0, err)
        lines = out.rstrip('\n').split('\n')
        at = next(i for i, line in enumerate(lines) if line.startswith('https://'))
        self.assertTrue(lines[at - 1].startswith('/invite/') and lines[at - 1].endswith(frag), lines[at - 1])
        self.assertRegex(lines[at], r'^https://sf\.home\.lan/invite/[A-Za-z0-9_-]{43}' + re.escape(frag) + '$')
        self.assertEqual('\n'.join(lines[at + 1:]), qrsvg.terminal(lines[at]), 'the QR code carries it too')
        self.assertIsNotNone(invites.check(self.conn, lines[at].rsplit('/', 1)[1].split('#')[0]))

    def test_setup_invite_with_qr_prints_the_link_s_code_after_it(self):
        from storageforge_index import qrsvg
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTH_DOMAIN': 'sf.home.lan', 'STORAGEFORGE_HTTPS_PORT': '443'}):
            code, out, err = self.run_cli('setup', 'invite', 'alice', '--role', 'admin', '--qr')
            self.assertEqual(code, 0, err)
            lines = out.rstrip('\n').split('\n')
            at = next(i for i, line in enumerate(lines) if line.startswith('https://'))
            self.assertRegex(lines[at], r'^https://sf\.home\.lan/invite/[A-Za-z0-9_-]{43}$')
            self.assertEqual('\n'.join(lines[at + 1:]), qrsvg.terminal(lines[at]), 'the QR code of the full link, last')
            code, out, err = self.run_cli('setup', 'invite', 'bob', '--role', 'viewer')
        self.assertEqual(code, 0, err)
        self.assertTrue(out.rstrip('\n').split('\n')[-1].startswith('https://'), 'no --qr, no code')
        with mock.patch.dict(os.environ):
            os.environ.pop('STORAGEFORGE_AUTH_DOMAIN', None)
            code, out, err = self.run_cli('setup', 'invite', 'cara', '--role', 'viewer', '--qr')
        self.assertEqual(code, 0, err)
        self.assertNotIn('█', out, 'a path alone is no link a phone can open')
        self.assertIn('no QR code', err)

    def test_setup_invite_renew_gives_a_lost_or_run_out_link_back_and_nothing_else(self):
        from storageforge_index import qrsvg
        with mock.patch.dict(os.environ, {'STORAGEFORGE_AUTH_DOMAIN': 'sf.home.lan', 'STORAGEFORGE_HTTPS_PORT': '8443'}):
            code, out, err = self.run_cli('setup', 'invite', 'alice', '--role', 'admin', '--days', '0.05')
            self.assertEqual(code, 0, err)
            old = next(w for w in out.split() if w.startswith('/invite/')).rsplit('/', 1)[1]
            self.conn.execute('UPDATE account_invites SET expires_at = 1 WHERE username = :u', {'u': 'alice'})   # run out
            code, out, err = self.run_cli('setup', 'invite', 'alice', '--renew', '--qr', '--days', '3')
            self.assertEqual(code, 0, err)
            self.assertIn('the old one no longer works', out)
            lines = out.rstrip('\n').split('\n')
            at = next(i for i, line in enumerate(lines) if line.startswith('https://'))
            self.assertRegex(lines[at], r'^https://sf\.home\.lan:8443/invite/[A-Za-z0-9_-]{43}$')
            self.assertEqual('\n'.join(lines[at + 1:]), qrsvg.terminal(lines[at]))
            new = lines[at].rsplit('/', 1)[1]
            self.assertIsNone(invites.check(self.conn, old), 'the lost link stays dead')
            self.assertIsNotNone(invites.check(self.conn, new))
            self.assertEqual(self.user('alice')['groups'], ['admins'], 'the role it was made with')
            self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'invite.renew'"), 1)
            # a real account, one never invited, and a person who set a password are refused, and nothing changes for them
            authelia.add_user(self.where, 'bob', PW, ['viewers'])
            code, out, err = self.run_cli('setup', 'invite', 'bob', '--renew')
            self.assertEqual((code, out), (2, ''))
            self.assertIn('no invite for bob', err)
            invites.set_password(self.conn, self.where, new, PW)
            code, out, err = self.run_cli('setup', 'invite', 'alice', '--renew')
            self.assertEqual((code, out), (2, ''))
            self.assertIn('already joined', err)
            self.assertEqual(self.run_cli('setup', 'invite', 'alice', '--renew', '--role', 'viewer')[0], 2)
            self.assertEqual(self.run_cli('setup', 'invite', 'carol')[0], 2, 'a new invite needs a role')

    def test_setup_invite_without_a_domain_prints_the_path_and_errors_say_why(self):
        with mock.patch.dict(os.environ):
            os.environ.pop('STORAGEFORGE_AUTH_DOMAIN', None)
            code, out, err = self.run_cli('setup', 'invite', 'alice', '--role', 'viewer')
            self.assertEqual(code, 0, err)
            self.assertIn('/invite/', out)
            self.assertNotIn('https://', out)
            code, out, err = self.run_cli('setup', 'invite', 'bob', '--role', 'wizard')
        self.assertEqual(code, 2)
        self.assertIn('no group maps to this role', err)


if __name__ == '__main__':
    unittest.main()
