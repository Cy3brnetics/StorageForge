"""Permissions and custom roles, and the sign-in groups that give them."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import re
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from storageforge_index import deploy, identity, permissions, preflight, scheduler, server, users
from storageforge_index.db import MIGRATIONS, Database
from signin import CODE, sign_in

PW = 'a long enough password'


def old_required_role(method, path):
    """required_role as it was before permissions: the built-in roles must keep exactly this."""
    under = lambda roots: any(path == r or path.startswith(r + '/') for r in roots)   # noqa: E731
    if path in ('/api/logout', '/api/reauth', '/api/me'):
        return 'viewer'
    if under(('/api/users', '/api/deploy/settings', '/api/audit/verify')):
        return 'admin'
    if method in ('GET', 'HEAD'):
        return 'operator' if path.rsplit('/', 1)[-1] in ('script', 'ansible') or path in ('/api/git/status', '/api/git/history', '/api/git/commit') else 'viewer'
    if under(('/api/keys', '/api/bindings', '/api/hostkey', '/api/access/grant', '/api/deploy/access', '/api/backups', '/api/planner/example')) \
            or (method == 'DELETE' and re.fullmatch(r'/api/hosts/[^/]+', path)):
        return 'admin'
    return 'operator'


# Deliberately tighter than before: these handed runnable scripts, and a report token, to viewers.
TIGHTENED = ('/install-script', '/cron', '/api/hostconfigs/bundle')
NEW_ROUTES = ('/api/reauth/webauthn', '/api/remote/nodes', '/api/jobs/state', '/dedupe', '/api/roles', '/api/search/hosts', '/api/clamav', '/api/security', '/api/map/', '/api/devices', '/api/dsl/', '/api/fleet', '/api/netscan', '/api/traffic', '/api/hostlogs', '/api/scans/signing', '/api/planner/versions', '/api/console', '/api/enclave', '/api/routecode', '/api/keys/ssh-ca', '/api/keys/nebula', '/api/keys/rotation', '/api/version/check', '/api/agents', '/export/', '/api/workloads/captures', '/api/toolbox', '/api/cloudinit', '/api/crypto/', '/api/access-rules', '/api/sfnet/rules/', '/api/sfnet/traffic', '/api/ring', '/api/lockdown', '/api/sfnet/devices', '/api/settings/branding', '/api/branding', '/api/licences', '/api/settings/features', '/api/edge', '/api/files-index', '/paths', '/api/setup/', '/api/hostusers', '/api/settings/session', '/api/session/alive')


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Database(f'sqlite:///{self.tmp.name}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'root', PW, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def as_user(self, name, role=None):
        if role:
            users.create(self.conn, name, PW, role)
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c


class RouteRules(Base):
    def rules(self):
        for rule in self.web.url_map.iter_rules():
            for method in rule.methods - {'OPTIONS', 'HEAD'}:
                path = re.sub(r'<int:\w+>', '1', rule.rule)
                path = re.sub(r'<any\(([^)]*)\):\w+>', lambda m: m[1].split(',')[0].strip(' "'), path)
                yield method, re.sub(r'<[^>]+>', 'x', path)

    def test_every_route_is_listed(self):
        missing = [(m, p) for m, p in self.rules() if permissions.required(m, p) == permissions.EVERYTHING]
        self.assertEqual(missing, [], 'add a rule to permissions._RULES')

    def test_every_rule_names_a_real_permission(self):
        for _, _, perm in permissions._RULES:
            self.assertIn(perm, permissions.ALL)

    def test_built_in_roles_keep_their_access(self):
        rank = {'viewer': 0, 'operator': 1, 'admin': 2}
        paths = set(self.rules())
        for rule in self.web.url_map.iter_rules():      # each verb of the routes that take one
            m = re.search(r'<any\(([^)]*)\):\w+>', rule.rule)
            if m and rule.rule.startswith('/api/'):
                for verb in m[1].split(','):
                    paths.add(('POST' if 'POST' in rule.methods else 'GET',
                               re.sub(r'<[^>]+>', 'x', rule.rule.replace(m[0], verb.strip(' "')))))
        for method, path in sorted(paths):
            if not path.startswith('/api/') or any(path.endswith(t) or t in path for t in TIGHTENED + NEW_ROUTES):
                continue
            before = rank[old_required_role(method, path)]
            for role, level in rank.items():
                self.assertEqual(permissions.allows(permissions.BUILTIN[role][1], method, path), level >= before, (role, method, path))

    def test_tightened_routes_need_scripts(self):
        for path in ('/api/scheduler/schedules/1/install-script', '/api/scheduler/schedules/1/cron', '/api/hostconfigs/bundle'):
            self.assertEqual(permissions.required('GET', path), 'plans.scripts')
            self.assertFalse(permissions.allows(permissions.BUILTIN['viewer'][1], 'GET', path))

    def test_unlisted_routes_are_denied(self):
        self.assertEqual(permissions.required('POST', '/api/some-new-route'), permissions.EVERYTHING)
        self.assertFalse(permissions.allows(permissions.BUILTIN['operator'][1], 'POST', '/api/some-new-route'))
        self.assertTrue(permissions.allows(permissions.ALL, 'POST', '/api/some-new-route'))


class SearchOnly(Base):
    def test_only_search_answers(self):
        c = self.as_user('sam', 'search')
        self.assertEqual(c.get('/api/search?q=*').status_code, 200)
        self.assertEqual(c.get('/api/search/hosts').status_code, 200)
        self.assertEqual(c.get('/api/me').json['permissions'], ['search.files'])
        # and its own hardware keys, which any signed-in account manages (permissions.OWN_KEYS)
        allowed = {'/api/search', '/api/search/hosts', *permissions.ANYONE, '/api/security/webauthn', '/api/security/webauthn/<int:key_id>',
                   '/api/security/webauthn/register/begin', '/api/security/webauthn/register/finish', '/api/security/webauthn/assert/begin', '/api/security/webauthn/assert/finish'}
        for rule in self.web.url_map.iter_rules():
            if not rule.rule.startswith('/api/') or rule.rule in allowed or rule.rule in ('/api/jobs/report', '/api/jobs/state', '/api/scheduler/report'):
                continue
            path = re.sub(r'<int:\w+>', '1', rule.rule)
            path = re.sub(r'<any\(([^)]*)\):\w+>', lambda m: m[1].split(',')[0].strip(' "'), path)
            path = re.sub(r'<[^>]+>', 'x', path)
            for method in rule.methods - {'OPTIONS', 'HEAD'}:
                self.assertEqual(c.open(path, method=method, json={}).status_code, 403, (method, path))

    def test_lands_on_the_search_page(self):
        c = self.as_user('sam', 'search')
        for page in ('/', '/planner', '/manage', '/security', '/logs', '/admin'):
            r = c.get(page)
            self.assertEqual((r.status_code, r.headers['Location']), (302, '/search'))
        self.assertIn(b'id="sform"', c.get('/search').data)
        self.assertEqual(self.web.test_client().get('/search').status_code, 302)

    def test_admin_users_page_is_guarded_by_user_or_role_permissions(self):
        self.assertEqual(self.web.test_client().get('/admin/users').status_code, 302)
        for role in ('search', 'viewer', 'operator'):
            c = self.as_user(f'u_{role}', role)
            self.assertEqual(c.get('/admin/users').status_code, 403, role)
        admin = self.as_user('root')
        r = admin.get('/admin/users')
        self.assertEqual(r.status_code, 200)
        self.assertIn(b'id="ad-sec-users"', r.data)


class CustomRoles(Base):
    def test_deploy_access_list_is_readable_without_permission_to_change_it(self):
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user) VALUES ('pve-lab', 'pve-lab', 'scan')")
        viewer = self.as_user('viewer-one', 'viewer')
        response = viewer.get('/api/deploy/access')
        self.assertEqual(response.status_code, 200)
        self.assertEqual([(r['host'], r['state']) for r in response.json['access']], [('pve-lab', 'none')])
        self.assertEqual(viewer.post('/api/deploy/access', json={'host': 'pve-lab'}).status_code, 403)

    def test_a_custom_role_gets_what_it_lists(self):
        admin = self.as_user('root')
        r = admin.post('/api/roles', json={'name': 'scanner', 'description': 'runs scans', 'permissions': ['scans.view', 'hosts.view']})
        self.assertEqual(r.status_code, 200)
        self.assertIn('scanner', [x['name'] for x in r.json['roles']])
        c = self.as_user('scott', 'scanner')
        self.assertEqual(c.get('/api/jobs').status_code, 200)
        self.assertEqual(c.get('/api/keys').status_code, 403)
        admin.put('/api/roles/scanner', json={'permissions': ['hosts.view']})
        self.assertEqual(c.get('/api/jobs').status_code, 403)            # takes effect at once

    def test_built_in_roles_are_fixed(self):
        admin = self.as_user('root')
        for r in (admin.put('/api/roles/viewer', json={'permissions': []}), admin.delete('/api/roles/admin'),
                  admin.post('/api/roles', json={'name': 'operator', 'permissions': []})):
            self.assertEqual(r.status_code, 400)
        self.assertEqual(admin.post('/api/roles', json={'name': 'x', 'permissions': ['no.such']}).status_code, 400)

    def test_a_role_in_use_stays(self):
        admin = self.as_user('root')
        admin.post('/api/roles', json={'name': 'temp', 'permissions': []})
        users.create(self.conn, 'tess', PW, 'temp')
        identity.set_mapping(self.conn, identity.DEFAULT_GROUPS, 'test')      # the harness gave temp a group of its own: not this test's
        self.assertIn('still have', admin.delete('/api/roles/temp').json['error'])
        users.remove(self.conn, 'tess')
        mapping = {g['group']: g['role'] for g in admin.get('/api/roles').json['groups']}
        self.assertEqual(admin.put('/api/roles/groups', json={'groups': {**mapping, 'temps': 'temp'}}).status_code, 200)
        self.assertIn('sign-in group', admin.delete('/api/roles/temp').json['error'])
        self.assertEqual(admin.put('/api/roles/groups', json={'groups': mapping}).status_code, 200)
        self.assertEqual(admin.delete('/api/roles/temp').status_code, 200)

    def test_a_missing_role_allows_nothing(self):
        self.assertEqual(users.permissions_of(self.conn, 'gone'), frozenset())

    def test_nobody_hands_out_more_than_they_hold(self):
        admin = self.as_user('root')
        admin.post('/api/roles', json={'name': 'helpdesk', 'permissions': ['users.manage', 'roles.manage', 'hosts.view', 'search.files']})
        c = self.as_user('hal', 'helpdesk')
        mapping = {g['group']: g['role'] for g in c.get('/api/roles').json['groups']}
        for r in (c.put('/api/roles/groups', json={'groups': {**mapping, 'hal-friends': 'admin'}}),
                  c.put('/api/roles/groups', json={'groups': {g: r for g, r in mapping.items() if r != 'operator'}}),
                  c.post('/api/roles', json={'name': 'mine', 'permissions': ['deploy.apply']}),
                  c.put('/api/users/root', json={'disabled': True}),
                  c.delete('/api/users/root')):
            self.assertEqual(r.status_code, 403, r.json)
        # a role is never set here: it comes from the person's groups in the sign-in service
        self.assertEqual(c.put('/api/users/hal', json={'role': 'admin'}).status_code, 400)
        self.assertEqual(c.put('/api/roles/groups', json={'groups': {**mapping, 'lookers': 'search'}}).status_code, 200)
        self.assertEqual(c.post('/api/roles', json={'name': 'lesser', 'permissions': ['hosts.view']}).status_code, 200)


class DeployLimits(Base):
    def test_mode_and_destructive_are_checked(self):
        admin = self.as_user('root')
        admin.post('/api/roles', json={'name': 'dry', 'permissions': ['deploy.report']})
        c = self.as_user('dana', 'dry')
        self.assertEqual(c.post('/api/deploy/start', json={'kind': 'jobs', 'ref': 'x', 'mode': 'apply'}).status_code, 403)
        self.assertEqual(c.post('/api/deploy/start', json={'kind': 'jobs', 'ref': 'x', 'destructive': True}).status_code, 403)
        self.assertNotEqual(c.post('/api/deploy/start', json={'kind': 'nope', 'ref': 'x', 'mode': 'report'}).status_code, 403)


class Migration(unittest.TestCase):
    def test_blueprint_upgrade_preserves_original_and_backup(self):
        import json
        import sqlite3
        from pathlib import Path
        from storageforge_index import backup, graph

        with tempfile.TemporaryDirectory() as tmp:
            db = Database(f'sqlite:///{tmp}/old.db')
            conn = db.connect()
            self.addCleanup(conn.close)
            for script in sorted((MIGRATIONS / 'sqlite').glob('*.sql')):
                if int(script.name.split('_')[0]) < 74:
                    conn.raw.executescript(script.read_text())
            original = '{"metadata":{"host":"planned"},"devices":[]}'
            conn.execute("INSERT INTO blueprints VALUES ('planned', :bp, 123)", {'bp': original})
            old_backup = backup.create(db, 'essentials', Path(tmp))['path']
            db.migrate(conn)
            edited = {'metadata': {'host': 'planned'}, 'links': [{'path': '/new'}]}
            graph.store_blueprint(conn, edited)
            self.assertEqual(graph.stored_blueprint(conn, 'planned'), edited)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute('DELETE FROM blueprints')
            new_backup = backup.create(db, 'essentials', Path(tmp))['path']
            for path, expected in ((old_backup, json.loads(original)), (new_backup, edited)):
                saved = Database(path).connect()
                try:
                    self.assertEqual(saved.scalar('SELECT body_json FROM blueprints'), original)
                    self.assertEqual(graph.stored_blueprint(saved, 'planned'), expected)
                finally:
                    saved.close()

    def test_upgrade_keeps_accounts_and_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(f'sqlite:///{tmp}/idx.db')
            conn = db.connect()
            for f in sorted((MIGRATIONS / 'sqlite').glob('*.sql')):
                if int(f.name.split('_')[0]) < 24:
                    conn.raw.executescript(f.read_text())
            now = int(time.time())
            conn.execute("INSERT INTO users (username, password_hash, created_at, role) VALUES ('old', 'h', :t, 'operator')", {'t': now})
            uid = conn.scalar("SELECT user_id FROM users WHERE username = 'old'")
            conn.execute("INSERT INTO web_sessions (sid_hash, user_id, created_at) VALUES ('s', :u, :t)", {'u': uid, 't': now})
            self.assertEqual(db.migrate(conn), ['024_roles_invites.sql', '025_invite_grants.sql', '026_job_state.sql', '027_key_origin.sql', '028_remote_nodes.sql', '029_schedule_pending_token.sql', '030_clamav.sql', '031_ransomware_defense.sql', '032_security_measured.sql', '033_host_network.sql', '034_map.sql', '035_map_more.sql', '036_security_more.sql', '037_device_credentials.sql', '038_network_devices.sql', '039_sentinel_permission.sql', '040_host_log_lines.sql', '041_scan_signing.sql', '042_design_versions.sql', '043_host_log_ingest.sql', '044_notifications.sql', '045_log_rules.sql', '046_enclave_layers.sql', '048_ssh_ca.sql', '053_agents.sql', '055_agent_tunnel.sql', '056_agent_receiver.sql', '057_agent_guard.sql', '058_log_push.sql', '059_agent_plugins.sql', '061_log_anomalies.sql', '062_netconsole_pstore.sql', '063_secret_store.sql', '067_api_connections.sql', '068_api_token_expiry.sql', '069_workload_captures.sql', '071_toolbox.sql', '072_toolbox_bundles.sql', '073_host_design_inputs.sql', '074_host_design_sections.sql', '075_user_trusted_since.sql', '076_deploy_run_timeout.sql', '077_docker_settings.sql', '078_cloudinit_templates.sql', '079_job_state_details.sql', '080_device_snmp.sql', '081_pq_ssh.sql', '082_pq_verifiers.sql', '083_host_tls.sql', '084_docker_engines.sql', '086_agent_mldsa.sql', '088_scan_mldsa.sql', '089_remote_node_script.sql', '090_pq_allowances.sql', '091_pq_net_records.sql', '092_pq_legacy.sql', '093_tls_checked_group.sql', '095_agent_manifest_aside.sql', '096_netdash_samples.sql', '097_host_locations.sql', '099_access_rules.sql', '100_files_index_tokens.sql', '103_sfnet_operators.sql', '104_host_paths.sql', '105_sfnet_operator_keys.sql', '106_lockdown.sql', '107_lockdown_enforce.sql', '108_invites.sql', '109_preupdate_snapshots.sql', '110_host_users.sql', '111_host_users_adopt.sql', '113_web_session_idle.sql'])
            self.assertEqual(db.migrate(conn), [], 'a migration that does not record itself runs again at every start')
            self.assertEqual(conn.scalar("SELECT role FROM users WHERE username = 'old'"), 'operator')
            self.assertEqual(conn.scalar('SELECT count(*) FROM web_sessions'), 1)
            users.set_role(conn, 'old', 'search')                             # the old CHECK is gone
            conn.execute("INSERT INTO roles (name, permissions, created_at, created_by) VALUES ('c', '[]', 1, 'x')")
            users.set_role(conn, 'old', 'c')
            with self.assertRaises(users.UserError):
                users.set_role(conn, 'old', 'nope')
            conn.close()
        self.assertTrue(sqlite3.sqlite_version_info >= (3, 35))



class PrivilegeChain(Base):
    """A planner or dry-run account must not reach root on a host through how a request is spelled."""
    def setUp(self):
        super().setUp()
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, ssh_port) VALUES ('h1', '10.9.9.9', 'root', 22)")
        self.started = []
        for target, attr, stub in ((deploy, 'start_group', lambda _db, items, _who, **_k: (self.started.extend(items), 'a' * 32)[1]),
                                   (deploy, 'ready', lambda *_a, **_k: True), (preflight, 'blockers', lambda *_a, **_k: [])):
            patcher = mock.patch.object(target, attr, stub)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.admin = self.as_user('root')
        self.task = self.admin.post('/api/tasks', json={'name': 'raw', 'host': 'h1', 'blocks': [{'type': 'command', 'params': {'cmd': 'id'}}]}).json['id']

    def with_perms(self, name, *perms):
        users.save_role(self.conn, name, '', list(perms), 'root', True)
        return self.as_user(name, name)

    def test_a_dry_run_cannot_run_for_real(self):
        c = self.with_perms('dry', 'deploy.report', 'deploy.view')
        self.assertEqual(c.post('/api/deploy/start', json={'kind': 'tasks', 'ref': self.task, 'mode': 'report', 'run': True}).status_code, 400)
        self.assertEqual(self.started, [])

    def test_remove_does_not_excuse_a_run(self):
        c = self.with_perms('applier', 'deploy.report', 'deploy.apply', 'deploy.view')
        self.assertEqual(c.post('/api/deploy/start', json={'kind': 'tasks', 'ref': self.task, 'mode': 'apply', 'remove': True, 'run': True}).status_code, 400)
        self.assertEqual(c.post('/api/deploy/start', json={'kind': 'tasks', 'ref': self.task, 'mode': 'apply', 'run': True}).status_code, 403)
        self.assertEqual(self.started, [])

    def test_the_command_check_sees_the_saved_type(self):
        c = self.with_perms('planner', 'plans.view', 'plans.edit')
        base = {'host': 'h1', 'cron_expr': '0 3 * * *', 'task_ref': 'id'}
        for i, spelled in enumerate(('command', 'Command', ' COMMAND ')):
            self.assertEqual((spelled, c.post('/api/scheduler/schedules', json={**base, 'name': f's{i}', 'task_type': spelled}).status_code), (spelled, 403))
        plain = self.admin.post('/api/tasks', json={'name': 'plain', 'host': 'h1', 'blocks': [{'type': 'require_mounted', 'params': {'path': '/'}}]}).json['id']
        sid = c.post('/api/scheduler/schedules', json={**base, 'name': 'ok', 'task_type': 'task', 'task_ref': str(plain)}).json['schedule']['schedule_id']
        self.assertEqual(c.put(f'/api/scheduler/schedules/{sid}', json={'task_type': 'COMMAND'}).status_code, 403)
        c2 = self.with_perms('pauser', 'plans.view', 'plans.edit', 'deploy.apply')
        unchanged = scheduler.schedule_hash(self.conn, scheduler.get_schedule(self.conn, sid))
        with mock.patch.object(scheduler, 'installed', lambda _c: {str(sid): [{'host': 'h1', 'hash': unchanged, 'at': 0, 'by': 'x'}]}):
            self.assertEqual(c2.put(f'/api/scheduler/schedules/{sid}', json={'task_ref': str(self.task)}).status_code, 200)    # planning it is allowed
            self.assertEqual(c2.post(f'/api/scheduler/schedules/{sid}/pause', json={'paused': True}).status_code, 403)         # pushing it is not
            self.assertEqual(self.started, [])
            c2.put(f'/api/scheduler/schedules/{sid}', json={'task_ref': str(plain)})
            self.assertEqual(c2.post(f'/api/scheduler/schedules/{sid}/pause', json={'paused': True}).status_code, 200)         # an unchanged one stops

    def test_env_is_for_commands_only(self):
        plain = self.admin.post('/api/tasks', json={'name': 'plain', 'host': 'h1', 'blocks': [{'type': 'require_mounted', 'params': {'path': '/'}}]}).json['id']
        r = self.admin.post('/api/scheduler/schedules', json={'name': 'e', 'host': 'h1', 'cron_expr': '0 3 * * *', 'task_type': 'task', 'task_ref': str(plain), 'config': {'env': {'RSYNC_RSH': 'x'}}})
        self.assertEqual(r.status_code, 400)

    def test_state_changes_come_from_this_origin(self):
        for headers in ({'Sec-Fetch-Site': 'same-site'}, {'Sec-Fetch-Site': 'cross-site'}, {'Origin': 'https://evil.example'}, {'Origin': 'null'}):
            self.assertEqual((headers, self.admin.post('/api/logout', headers=headers).status_code), (headers, 403))
        self.assertEqual(self.admin.get('/api/me', headers={'Sec-Fetch-Site': 'cross-site'}).status_code, 200)
        self.assertEqual(self.admin.post('/api/jobs/report', json={}).status_code, 401)     # no browser headers: judged by its token
        self.assertEqual(self.admin.post('/api/reauth', json={'method': 'totp', 'code': CODE}, headers={'Sec-Fetch-Site': 'same-origin'}).status_code, 200)
        self.assertEqual(self.admin.post('/api/reauth', json={'method': 'totp', 'code': CODE}, headers={'Origin': 'https://localhost:8443'}).status_code, 200)   # the proxy passes the Host without its port

    def test_plain_http_tells_ports_apart(self):
        """SF-42: browsers send no Sec-Fetch-Site over plain HTTP, and SameSite lets a page on another port send the cookie."""
        for origin, host in (('http://nas:3000', 'nas:8000'), ('http://nas', 'nas:8000'), ('https://nas:8000:x', 'nas:8000'), ('http://nas:bad', 'nas:8000')):
            self.assertEqual(self.admin.post('/api/logout', headers={'Origin': origin, 'Host': host}).status_code, 403, origin)
        for origin, host in (('http://nas:8000', 'nas:8000'), ('https://nas', 'nas:443'), ('http://nas', 'nas:80')):
            self.assertNotEqual(self.admin.post('/api/logout', headers={'Origin': origin, 'Host': host}).status_code, 403, origin)

if __name__ == '__main__':
    unittest.main()
