"""The MCP server (mcp_server.py, docs/mcp.md): which tools there are and that none changes a host, that each one asks the permission of its
web route, that answers carry no secrets, that bearer tokens are web sessions and end with them, and the streamable HTTP endpoint end to
end through the MCP SDK when it is installed. No host is reached: the one tool that would scan is given a stand-in scanner."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import importlib
import io
import json
import sys
import tempfile
import time
import unittest
from unittest import mock

from storageforge_index import mcp_server as m
from storageforge_index import moves, users
from storageforge_index.db import Database

PW = 'a long enough password'

try:
    import mcp  # noqa: F401
    from starlette.testclient import TestClient
    HAVE_SDK = True
except ImportError:
    HAVE_SDK = False


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Database(f'sqlite:///{self.tmp.name}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        for name, role in (('ann', 'viewer'), ('olaf', 'operator'), ('sam', 'search'), ('ada', 'admin')):
            users.create(self.conn, name, PW, role)
        self.conn.execute("""INSERT INTO hosts (hostname, ip_address, os_info, ssh_host, ssh_port, last_scanned_at)
                             VALUES ('nas1', '192.0.2.10', 'Debian 13', '192.0.2.10', 22, 1765400000)""")
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'nas1'")
        self.conn.execute("""INSERT INTO mounts (host_id, mount_point, source, filesystem_type, total_bytes, used_bytes)
                             VALUES (:h, '/srv/tank', '/dev/sdb1', 'btrfs', 4000000000000, 1000000000000)""", {'h': hid})
        self.ts = m.Toolset(self.db)

    def who(self, name):
        return m.principal_for_user(self.conn, name, 'http')

    def audit_rows(self, action):
        return self.conn.all('SELECT actor, outcome, detail_json FROM audit_log WHERE action = :a ORDER BY audit_id', {'a': action})


class Registry(Base):
    def test_the_tools_are_the_read_scan_and_plan_tools_and_nothing_that_applies_or_runs_commands(self):
        self.assertEqual(set(m.GROUPS), {t.group for t in m.TOOLS.values()})
        for name in m.TOOLS:
            for word in ('apply', 'deploy_start', 'exec', 'command', 'console', 'shell', 'run_', 'delete', 'remove'):
                self.assertNotIn(word, name.replace('sf_deploy_runs', ''), name)
        self.assertTrue(all(t.read_only for t in m.TOOLS.values() if t.group == 'read'))
        self.assertEqual([t.name for t in m.TOOLS.values() if t.open_world], ['sf_request_scan'])

    def test_every_tool_names_a_route_with_a_real_permission(self):
        from storageforge_index import permissions
        for t in m.TOOLS.values():
            for kind in ('moves', 'changes', 'tasks', 'shares'):
                need = t.permission({'kind': kind})
                self.assertNotEqual(need, permissions.EVERYTHING, t.name)
                self.assertTrue(need is None or need in permissions.ALL, (t.name, need))
            self.assertTrue(t.description.strip(), t.name)

    def test_every_group_is_on_by_default_and_a_group_switched_off_cannot_be_called(self):
        self.assertEqual(sorted(self.ts.enabled), sorted(m.TOOLS))
        off = m.Toolset(self.db, frozenset({'scan', 'plans'}))
        self.assertNotIn('sf_request_scan', off.enabled)
        with self.assertRaisesRegex(m.Refused, 'switched off'):
            off.call('sf_request_scan', {'host': 'nas1'}, self.who('ada'))
        with self.assertRaisesRegex(m.Refused, 'no tool'):
            self.ts.call('sf_apply_plan', {}, self.who('ada'))
        with self.assertRaisesRegex(ValueError, 'no tool group'):
            m.Toolset(self.db, frozenset({'apply'}))

    def test_the_catalog_says_on_for_each_default_and_off_for_what_was_switched_off(self):
        rows = {r['name']: r for r in m.tool_catalog({'read'})}
        self.assertTrue(rows['sf_list_hosts']['enabled'])
        self.assertFalse(rows['sf_request_scan']['enabled'])
        self.assertEqual(rows['sf_plan_script']['permission'], 'plans.scripts')


class Permissions(Base):
    def test_a_viewer_reads_the_index(self):
        hosts = self.ts.call('sf_list_hosts', {}, self.who('ann'))
        self.assertEqual([h['hostname'] for h in hosts['hosts']], ['nas1'])
        d = self.ts.call('sf_host_details', {'host': '192.0.2.10'}, self.who('ann'))
        self.assertEqual(d['host']['hostname'], 'nas1')
        self.assertEqual(d['mounts'][0]['mount_point'], '/srv/tank')
        self.assertEqual(d['omitted'], [])
        self.assertEqual(self.ts.call('sf_health', {}, self.who('ann'))['hosts'], 1)
        self.assertIn('alerts', self.ts.call('sf_alerts', {}, self.who('ann')))
        self.assertEqual(self.ts.call('sf_whoami', {}, self.who('ann'))['role'], 'viewer')

    def test_an_account_without_the_routes_permission_is_refused_and_the_refusal_is_audited(self):
        with self.assertRaisesRegex(m.Refused, 'needs hosts.view'):
            self.ts.call('sf_list_hosts', {}, self.who('sam'))
        with self.assertRaisesRegex(m.Refused, 'needs scans.run'):
            self.ts.call('sf_request_scan', {'host': 'nas1'}, self.who('ann'))
        with self.assertRaisesRegex(m.Refused, 'needs plans.scripts'):
            self.ts.call('sf_plan_script', {'kind': 'moves', 'ref': '1'}, self.who('ann'))
        rows = self.audit_rows('mcp.tool')
        self.assertEqual([(a, o) for a, o, _ in rows], [('mcp:sam', 'denied'), ('mcp:ann', 'denied'), ('mcp:ann', 'denied')])
        self.assertEqual(json.loads(rows[1][2]), {'needs': 'scans.run', 'tool': 'sf_request_scan'})

    def test_the_search_role_may_search_but_sees_no_host_details(self):
        self.assertEqual(self.ts.call('sf_search_files', {'pattern': '*.iso'}, self.who('sam')), {'results': []})
        with self.assertRaises(m.Refused):
            self.ts.call('sf_host_details', {'host': 'nas1'}, self.who('sam'))

    def test_a_part_of_the_host_the_role_may_not_see_is_left_out_and_named(self):
        self.conn.execute("INSERT INTO roles (name, description, permissions, created_at, created_by) VALUES ('hostsonly', '', :p, 0, 'test')",
                          {'p': json.dumps(['hosts.view'])})
        users.create(self.conn, 'hal', PW, 'hostsonly')
        d = self.ts.call('sf_host_details', {'host': 'nas1'}, self.who('hal'))
        self.assertEqual(sorted(d['omitted']), ['containers', 'shares'])
        self.assertNotIn('shares', d)

    def test_an_unknown_host_or_a_bad_argument_is_a_plain_refusal(self):
        with self.assertRaisesRegex(m.Refused, 'has not been scanned'):
            self.ts.call('sf_host_details', {'host': 'nowhere'}, self.who('ann'))
        with self.assertRaisesRegex(m.Refused, 'sf_list_hosts'):
            self.ts.call('sf_list_hosts', {'surprise': 1}, self.who('ann'))
        with self.assertRaisesRegex(m.Refused, 'kind is'):
            self.ts.call('sf_check_plan', {'kind': 'bogus', 'ref': '1'}, self.who('ann'))

    def test_stdio_acts_as_its_account_and_stops_when_that_account_is_disabled(self):
        ts = m.Toolset(self.db, stdio_user='ann')
        self.assertEqual(ts.call('sf_whoami')['via'], 'stdio')
        users.set_disabled(self.conn, 'ann', True)
        with self.assertRaisesRegex(m.Refused, 'disabled'):
            ts.call('sf_whoami')

    def test_http_with_no_account_on_the_request_runs_nothing(self):
        with self.assertRaisesRegex(m.Refused, 'no signed-in account'):
            self.ts.call('sf_whoami')


class Plans(Base):
    def test_a_plan_is_listed_checked_and_its_report_only_script_is_handed_out_and_audited(self):
        pid = moves.save_plan(self.conn, {'name': 'nothing yet', 'steps': []}, 'test')
        olaf = self.who('olaf')
        self.assertEqual([p['id'] for p in self.ts.call('sf_list_plans', {'kind': 'moves'}, olaf)['plans']], [pid])
        self.assertEqual(self.ts.call('sf_check_plan', {'kind': 'moves', 'ref': str(pid)}, olaf)['plan'], pid)
        s = self.ts.call('sf_plan_script', {'kind': 'moves', 'ref': str(pid)}, olaf)
        self.assertTrue(s['script'].startswith('#!'))
        self.assertIn('report-only', s['runs'])
        self.assertEqual([(a, o) for a, o, _ in self.audit_rows('moves.script')], [('mcp:olaf', 'ok')])
        with self.assertRaisesRegex(m.Refused, 'no'):
            self.ts.call('sf_check_plan', {'kind': 'moves', 'ref': '999'}, olaf)


class Scans(Base):
    def test_a_scan_is_a_job_row_and_a_second_ask_keeps_the_job_that_is_waiting(self):
        with mock.patch.object(m.Scans, '_run'):
            a = self.ts.call('sf_request_scan', {'host': '192.0.2.10'}, self.who('olaf'))
            b = self.ts.call('sf_request_scan', {'host': 'nas1'}, self.who('olaf'))
        self.assertEqual((a['host'], a['started']), ('nas1', True))
        self.assertEqual((b['job_id'], b['started']), (a['job_id'], False))
        self.assertEqual(self.conn.all('SELECT host, requested_by, status FROM scan_jobs'), [('nas1', 'mcp:olaf', 'queued')])
        self.assertEqual(len(self.audit_rows('mcp.scan.request')), 2)

    def test_the_scan_runs_through_the_vault_runner_and_writes_its_end(self):
        jid = self.conn.scalar("INSERT INTO scan_jobs (host, requested_by, queued_at) VALUES ('nas1', 'mcp:olaf', 0) RETURNING job_id")
        with mock.patch('storageforge_index.runner.scan_via_vault', return_value={'status': 'ok', 'entries': 3}) as scan, \
                mock.patch('storageforge_index.alerts.evaluate'):
            self.ts.scans._run(jid, 'nas1', 'mcp:olaf')
        self.assertEqual(scan.call_args.args[1], 'nas1')
        self.assertEqual(scan.call_args.kwargs['actor'], 'mcp:olaf')
        self.assertEqual(self.conn.scalar('SELECT status FROM scan_jobs WHERE job_id = :j', {'j': jid}), 'ok')

    def test_a_failed_scan_is_written_with_its_error_scrubbed(self):
        jid = self.conn.scalar("INSERT INTO scan_jobs (host, requested_by, queued_at) VALUES ('nas1', 'mcp:olaf', 0) RETURNING job_id")
        with mock.patch('storageforge_index.runner.scan_via_vault', side_effect=RuntimeError('ssh said password=hunter2hunter2')), \
                mock.patch('storageforge_index.alerts.evaluate'):
            self.ts.scans._run(jid, 'nas1', 'mcp:olaf')
        status, result = self.conn.all('SELECT status, result_json FROM scan_jobs WHERE job_id = :j', {'j': jid})[0]
        self.assertEqual(status, 'failed')
        self.assertNotIn('hunter2', result)


class Redaction(Base):
    def test_secret_fields_are_blanked_and_secrets_in_text_are_scrubbed(self):
        out = m.redact({'name': 'job', 'password': 'pw-1', 'nested': [{'api_key': 'k', 'token_id': 'root@pam!sf', 'tokens': 3}],
                        'env': 'MYSQL_PASSWORD=hunter2 and Authorization: Bearer abcdefghijklmnop',
                        'key': '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----',
                        'secret': None, 'vault_key': '', 'has_secret': True})
        self.assertEqual(out['password'], m.REDACTED)
        self.assertEqual(out['nested'][0], {'api_key': m.REDACTED, 'token_id': 'root@pam!sf', 'tokens': 3})
        self.assertNotIn('hunter2', out['env'])
        self.assertNotIn('abcdefghijklmnop', out['env'])
        self.assertNotIn('BEGIN OPENSSH PRIVATE KEY-----\nb3Bl', out['key'])
        self.assertEqual((out['secret'], out['vault_key'], out['has_secret']), (None, '', True))

    def test_what_a_tool_answers_is_redacted_before_it_leaves(self):
        m.TOOLS['sf_leaky'] = m.Tool('sf_leaky', 'read', lambda a: ('GET', '/api/hosts'),
                                     lambda ctx: {'ok': 1, 'smb_password': 'x', 'log': 'token=abcd1234abcd'}, 'test')
        self.addCleanup(m.TOOLS.pop, 'sf_leaky')
        out = m.Toolset(self.db).call('sf_leaky', {}, self.who('ann'))
        self.assertEqual(out['smb_password'], m.REDACTED)
        self.assertNotIn('abcd1234abcd', out['log'])

    def test_an_answer_too_large_is_cut_and_says_so(self):
        out = m._bounded({'x': 'y' * 1000}, limit=200)
        self.assertTrue(out['truncated'])
        self.assertLessEqual(len(out['preview']), 100)


class BearerTokens(Base):
    def token(self, name='ann'):
        return users.issue_bearer(self.conn, m.principal_user(self.conn, name))

    def test_a_token_is_a_session_of_its_account_and_only_its_hash_is_kept(self):
        tok = self.token()
        self.assertRegex(tok, r'^sfmcp_\d+_\d+_[A-Za-z0-9_-]{43}$')
        self.assertEqual(m.principal_for_token(self.conn, tok).username, 'ann')
        self.assertFalse(any(tok.rsplit('_', 1)[1] in str(r) for r in self.conn.all('SELECT * FROM web_sessions')))

    def test_a_token_ends_when_revoked_signed_out_everywhere_or_given_a_wrong_or_malformed_value(self):
        for end in (lambda t: users.revoke_bearer(self.conn, t), lambda t: users.end_all_sessions(self.conn, 'ann')):
            tok = self.token()
            end(tok)
            self.assertIsNone(m.principal_for_token(self.conn, tok))
        tok = self.token()
        self.assertIsNone(m.principal_for_token(self.conn, tok[:-1] + ('A' if tok[-1] != 'A' else 'B')))
        for bad in ('', None, 'Bearer x', tok + 'x', tok.replace('sfmcp_', 'sfmcq_')):
            self.assertIsNone(m.principal_for_token(self.conn, bad))

    def test_a_changed_role_or_a_disabled_account_ends_its_tokens_at_once(self):
        tok = self.token()
        users.set_role(self.conn, 'ann', 'viewer')
        self.assertIsNone(m.principal_for_token(self.conn, tok))
        tok = self.token('olaf')
        users.set_disabled(self.conn, 'olaf', True)
        self.assertIsNone(m.principal_for_token(self.conn, tok))

    def test_a_token_lasts_the_minutes_it_was_made_for_and_no_longer(self):
        tok = self.token()
        self.conn.execute('UPDATE web_sessions SET created_at = :t', {'t': int(time.time()) - users.SESSION_MINUTES * 60 - 5})
        self.assertIsNone(m.principal_for_token(self.conn, tok))
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM web_sessions'), 0)
        tok = users.issue_bearer(self.conn, m.principal_user(self.conn, 'ann'), 240)
        self.conn.execute('UPDATE web_sessions SET created_at = :t', {'t': int(time.time()) - 239 * 60})
        self.assertEqual(m.principal_for_token(self.conn, tok).username, 'ann')
        self.conn.execute('UPDATE web_sessions SET created_at = :t', {'t': int(time.time()) - 241 * 60})
        self.assertIsNone(m.principal_for_token(self.conn, tok))
        for bad in (users.SESSION_MINUTES - 1, users.MAX_SESSION_MINUTES + 1):
            with self.assertRaises(users.UserError):
                users.issue_bearer(self.conn, m.principal_user(self.conn, 'ann'), bad)

    def test_the_token_command_takes_no_password_and_audits_both_outcomes(self):
        out = io.StringIO()
        with mock.patch('sys.stdin', io.StringIO('')), mock.patch('sys.stderr', io.StringIO()):
            self.assertEqual(m.main(['--db', self.db.url, 'token', '--user', 'nobody']), 1)
        with mock.patch('sys.stdin', io.StringIO('')), mock.patch('sys.stdout', out), mock.patch('sys.stderr', io.StringIO()):
            self.assertEqual(m.main(['--db', self.db.url, 'token', '--user', 'ann', '--minutes', '120']), 0)
        tok = out.getvalue().strip()
        self.assertEqual(m.principal_for_token(self.conn, tok).username, 'ann')
        self.assertEqual([o for _, o, _ in self.audit_rows('mcp.token')], ['denied', 'ok'])
        self.assertFalse(any(tok in d for _, _, d in self.audit_rows('mcp.token')))
        with mock.patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
            m.main(['--db', self.db.url, 'token', '--user', 'ann', '--minutes', '9999'])
        with mock.patch('sys.stdin', io.StringIO(tok + '\n')), mock.patch('sys.stderr', io.StringIO()):
            self.assertEqual(m.main(['--db', self.db.url, 'token', '--revoke']), 0)
        self.assertIsNone(m.principal_for_token(self.conn, tok))


class CommandLine(Base):
    def test_tools_lists_every_tool_with_its_state(self):
        out = io.StringIO()
        with mock.patch('sys.stdout', out):
            self.assertEqual(m.main(['tools', '--json', '--disable', 'scan']), 0)
        rows = {r['name']: r['enabled'] for r in json.loads(out.getvalue())}
        self.assertFalse(rows['sf_request_scan'])
        self.assertTrue(rows['sf_list_hosts'])

    def test_http_refuses_an_address_that_is_not_loopback_unless_told(self):
        with self.assertRaisesRegex(SystemExit, 'not a loopback address'):
            m.main(['--db', self.db.url, 'http', '--listen', '0.0.0.0:8765'])
        self.assertEqual(m.listen_address('[::1]:9000'), ('::1', 9000))
        for bad in ('8765', 'host:', ':80', 'h:70000'):
            with self.assertRaises(ValueError):
                m.listen_address(bad)
        self.assertTrue(m.loopback('127.0.0.5') and m.loopback('localhost') and m.loopback('::1'))
        self.assertFalse(m.loopback('0.0.0.0') or m.loopback('192.0.2.1'))

    def test_stdio_needs_an_enabled_account(self):
        with self.assertRaisesRegex(SystemExit, 'no enabled account'):
            m.main(['--db', self.db.url, 'stdio', '--user', 'nobody'])

    def test_the_package_and_this_module_load_without_the_sdk(self):
        saved = {k: v for k, v in sys.modules.items() if k == 'mcp' or k.startswith('mcp.')}
        try:
            for k in saved:
                del sys.modules[k]
            sys.modules['mcp'] = None          # import mcp raises ImportError
            mod = importlib.reload(m)
            self.assertIn('sf_list_hosts', mod.TOOLS)
            with self.assertRaisesRegex(SystemExit, r"storageforge-indexer\[mcp\]"):
                mod._sdk()
        finally:
            del sys.modules['mcp']
            sys.modules.update(saved)
            importlib.reload(m)


@unittest.skipUnless(HAVE_SDK, 'the MCP SDK is not installed (pip install ".[mcp]")')
class Http(Base):
    H = {'accept': 'application/json, text/event-stream', 'content-type': 'application/json'}

    def rpc(self, client, method, params=None, token=None, n=[0]):
        n[0] += 1
        headers = self.H | ({'authorization': f'Bearer {token}'} if token else {})
        return client.post('/mcp', headers=headers, json={'jsonrpc': '2.0', 'id': n[0], 'method': method, 'params': params or {}})

    def client(self, ts=None):
        return TestClient(m.http_app(ts or self.ts, '127.0.0.1', 8765), base_url='http://127.0.0.1:8765')

    def init(self, c, tok):
        r = self.rpc(c, 'initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}}, tok)
        self.assertEqual(r.status_code, 200, r.text)

    def test_no_token_or_a_bad_one_never_reaches_mcp(self):
        with self.client() as c:
            r = self.rpc(c, 'tools/list')
            self.assertEqual(r.status_code, 401)
            self.assertIn('Bearer', r.headers['www-authenticate'])
            self.assertEqual(self.rpc(c, 'tools/list', token='sfmcp_1_1_' + 'x' * 43).status_code, 401)
            r = c.post('/mcp', headers=self.H | {'authorization': 'Basic YW5uOnB3'}, json={})
            self.assertEqual(r.status_code, 401)
        self.assertEqual([o for _, o, _ in self.audit_rows('mcp.auth')], ['denied'])

    def test_a_client_that_keeps_guessing_is_held_off(self):
        with self.client() as c:
            codes = [self.rpc(c, 'tools/list', token=f'sfmcp_1_1_{i:043d}').status_code for i in range(m.AUTH_FAILURES_PER_MINUTE + 2)]
            tok = users.issue_bearer(self.conn, m.principal_user(self.conn, 'ann'))
            held = self.rpc(c, 'tools/list', token=tok).status_code
        self.assertEqual(codes[:m.AUTH_FAILURES_PER_MINUTE], [401] * m.AUTH_FAILURES_PER_MINUTE)
        self.assertEqual(codes[-1], 429)
        self.assertEqual(held, 429)

    def test_a_token_lists_the_tools_and_calls_them_as_its_account(self):
        tok = users.issue_bearer(self.conn, m.principal_user(self.conn, 'ann'))
        with self.client() as c:
            self.init(c, tok)
            tools = {t['name']: t for t in self.rpc(c, 'tools/list', token=tok).json()['result']['tools']}
            self.assertEqual(set(tools), set(m.TOOLS))
            self.assertTrue(tools['sf_list_hosts']['annotations']['readOnlyHint'])
            self.assertFalse(tools['sf_request_scan']['annotations']['readOnlyHint'])
            self.assertEqual(tools['sf_host_details']['inputSchema']['required'], ['host'])
            r = self.rpc(c, 'tools/call', {'name': 'sf_whoami', 'arguments': {}}, tok).json()['result']
            self.assertFalse(r.get('isError'))
            self.assertIn('"user": "ann"', r['content'][0]['text'])
            r = self.rpc(c, 'tools/call', {'name': 'sf_request_scan', 'arguments': {'host': 'nas1'}}, tok).json()['result']
            self.assertTrue(r['isError'])
            self.assertIn('needs scans.run', r['content'][0]['text'])
            r = self.rpc(c, 'resources/read', {'uri': 'storageforge://permissions'}, tok).json()['result']
            self.assertIn('hosts.view', r['contents'][0]['text'])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM scan_jobs'), 0)

    def test_a_group_switched_off_is_not_offered(self):
        tok = users.issue_bearer(self.conn, m.principal_user(self.conn, 'ada'))
        with self.client(m.Toolset(self.db, frozenset({'scan', 'plans'}))) as c:
            self.init(c, tok)
            names = {t['name'] for t in self.rpc(c, 'tools/list', token=tok).json()['result']['tools']}
            r = self.rpc(c, 'tools/call', {'name': 'sf_request_scan', 'arguments': {'host': 'nas1'}}, tok).json()
        self.assertEqual(names, {t.name for t in m.TOOLS.values() if t.group == 'read'})
        self.assertTrue('error' in r or r['result'].get('isError'))

    def test_a_host_header_from_elsewhere_is_refused(self):
        tok = users.issue_bearer(self.conn, m.principal_user(self.conn, 'ann'))
        with TestClient(m.http_app(self.ts, '127.0.0.1', 8765), base_url='http://evil.example:8765') as c:
            self.assertIn(self.rpc(c, 'tools/list', token=tok).status_code, (403, 421))


if __name__ == '__main__':
    unittest.main()
