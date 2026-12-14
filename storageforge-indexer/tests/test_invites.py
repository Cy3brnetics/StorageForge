"""Invites (invites.py): people made in bulk, each with a one-time link. What must hold: a pasted list is checked line by line and nothing is
half made; only the hash of a token is stored; the account is locked until the password is set, and of two password requests one wins;
expired, revoked and replaced links fail alike; an address belongs to one account."""
from __future__ import annotations

import io
import contextlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from storageforge_index import authelia, cli, identity, invites
from storageforge_index.db import Database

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

    def make(self, *names, role='viewer', **kw):
        return invites.create(self.conn, self.where, [{'username': n, 'email': '', 'role': role} for n in names], 'admin', **kw)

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
        done = invites.create(self.conn, self.where, rows, 'admin')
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
                                                     {'username': 'c', 'email': '', 'role': 'viewer'}], 'admin')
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
        invites.revoke(self.conn, 'bob', 'admin', where=self.where)
        self.assertIsNone(invites.check(self.conn, b))
        self.assertNotIn('bob', authelia._users(self.where))
        self.assertIsNone(invites.check(self.conn, 'nonsense'))
        self.assertEqual(self.user('alice')['password'][:9], '$argon2id', 'still locked')
        self.assertFalse(authelia.check_hash(PW, self.user('alice')['password']))

    def test_renew_revokes_old(self):
        old = self.make('alice')[0]['token']
        invites.set_password(self.conn, self.where, old, PW)
        new = invites.renew(self.conn, 'alice', 'admin', 2, where=self.where)
        self.assertNotEqual(new['token'], old)
        self.assertIsNone(invites.check(self.conn, old))
        self.assertIsNotNone(invites.check(self.conn, new['token']))
        self.assertFalse(authelia.check_hash(PW, self.user('alice')['password']), 'locked again')
        self.assertEqual(len(invites.listing(self.conn)), 1)
        invites.set_password(self.conn, self.where, new['token'], PW)
        invites.finish(self.conn, new['token'])
        with self.assertRaises(invites.InviteError):
            invites.renew(self.conn, 'alice', 'admin', 2)
        with self.assertRaises(invites.InviteError):
            invites.renew(self.conn, 'nobody', 'admin', 2)
        actions = [r[0] for r in self.conn.all("SELECT action FROM audit_log WHERE action LIKE 'invite.%' ORDER BY audit_id")]
        self.assertEqual(actions, ['invite.create', 'invite.renew'])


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
