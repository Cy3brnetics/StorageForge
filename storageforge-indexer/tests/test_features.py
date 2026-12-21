"""Feature switches (features.py, routes_features.py, Admin → Features): who may read and change them, and that every change is audited;
what a feature turned off does (its links hidden, its API refused with 409 and its pages 404, after the permission check and never
instead of it; its background work not run; its data kept) and that turning it on again brings it back as it was; the rules that keep a
switch honest (what a feature needs, and what still runs on the hosts); the installer's default; and the command line."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import cli, features, hostlogs, permissions, server, users
from storageforge_index.db import Database
from test_design_versions import design
from signin import CODE, confirm, sign_in

PW = 'a long enough password'
STATIC = Path(server.__file__).with_name('static')


def line(n, at, message):
    return {'key': f'k{n}', 'at_us': int(at * 1e6), 'priority': 3, 'unit': 'sshd.service', 'ident': None, 'pid': None, 'message': message}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_FEATURES': ''})
        env.start()
        self.addCleanup(env.stop)
        self.db = Database(f'sqlite:///{self.tmp.name}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'root', PW, 'admin')
        self.app = server.App(self.db)
        self.web = server.create_app(self.app, 's' * 48)

    def client(self, name='root', role=None):
        if role:
            users.create(self.conn, name, PW, role)
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def turn_off(self, *names, c=None):
        r = (c or self.client()).put('/api/settings/features', json={'off': list(names)})
        self.assertEqual(r.status_code, 200, r.get_json())
        return r.get_json()


class Routes(Base):
    def test_only_settings_managers_read_and_change_them(self):
        self.assertEqual(permissions.required('GET', '/api/settings/features'), 'settings.manage')
        self.assertEqual(permissions.required('PUT', '/api/settings/features'), 'settings.manage')
        for role in ('search', 'viewer', 'operator'):
            c = self.client(f'u_{role}', role)
            self.assertEqual(c.get('/api/settings/features').status_code, 403, role)
            self.assertEqual(c.put('/api/settings/features', json={'off': ['moves']}).status_code, 403, role)
            self.assertEqual(c.get('/api/me').get_json()['features_off'], [], 'anyone signed in learns what is off')
        anon = self.web.test_client()
        self.assertEqual(anon.get('/api/settings/features').status_code, 401)
        self.assertEqual(anon.put('/api/settings/features', json={'off': ['moves']}).status_code, 401)
        self.assertEqual(features.off(self.conn), set())

    def test_the_state_says_each_switch_and_its_rules(self):
        st = self.client().get('/api/settings/features').get_json()
        self.assertEqual([f['name'] for f in st['features']], list(features.SWITCHABLE))
        by = {f['name']: f for f in st['features']}
        self.assertTrue(all(f['on'] for f in st['features']))
        self.assertEqual((by['toolbox']['needs'], by['workloads']['needed_by']), (['workloads'], ['toolbox']))
        self.assertEqual((by['backups']['needs'], by['moves']['needed_by']), (['moves'], ['backups']))
        self.assertEqual((st['off'], st['saved'], st['default']), ([], False, 'all'))

    def test_a_change_asks_to_confirm_it_is_you_and_every_change_is_audited(self):
        c = self.client()
        with c.session_transaction() as s:
            s['auth_at'] = 0
        r = c.put('/api/settings/features', json={'off': ['moves']})
        self.assertEqual((r.status_code, r.get_json().get('reauth')), (403, True))
        self.assertEqual(features.off(self.conn), set())
        self.assertEqual(c.post('/api/reauth', json={'password': PW}).status_code, 400, 'a password is never the confirmation')
        self.assertEqual(confirm(c, '000000').status_code, 403, 'a second factor the sign-in service does not take')
        self.assertEqual(c.put('/api/settings/features', json={'off': ['moves']}).status_code, 403)
        self.assertEqual(features.off(self.conn), set())
        self.assertEqual(confirm(c, CODE).status_code, 200)
        self.assertEqual(c.put('/api/settings/features', json={'off': ['nope']}).status_code, 409)
        self.assertEqual(c.put('/api/settings/features', json={'off': 'moves'}).status_code, 409)
        got = c.put('/api/settings/features', json={'off': ['moves', 'backups']}).get_json()
        self.assertEqual((got['turned_off'], got['turned_on']), (['backups', 'moves'], []))
        rows = self.conn.all("SELECT outcome, detail_json FROM audit_log WHERE action = 'settings.features' ORDER BY audit_id")
        self.assertEqual([r[0] for r in rows], ['denied', 'denied', 'ok'])
        self.assertIn('unknown feature', json.loads(rows[0][1])['why'])
        self.assertEqual(json.loads(rows[2][1])['turned_off'], ['backups', 'moves'])
        self.assertEqual(rows[-1][0], 'ok')
        back = c.put('/api/settings/features', json={'off': []}).get_json()
        self.assertEqual(back['turned_on'], ['backups', 'moves'])


class TurnedOff(Base):
    def test_the_pages_hide_it_and_me_says_it(self):
        self.turn_off('moves', 'backups', 'hostlogs')
        c = self.client()
        self.assertEqual(c.get('/api/me').get_json()['features_off'], ['backups', 'hostlogs', 'moves'])
        for path in ('/', '/datacenter', '/admin', '/security'):
            html = c.get(path).get_data(as_text=True)
            self.assertIn('<html lang="en" data-off="backups hostlogs moves">', html, path)
        self.turn_off()
        self.assertIn('<html lang="en">', c.get('/').get_data(as_text=True), 'nothing off: nothing said')

    def test_its_api_answers_409_and_its_pages_404(self):
        c = self.client()
        self.assertEqual(c.get('/api/moves').status_code, 200)
        self.assertEqual(c.get('/planner').status_code, 200)
        self.turn_off('moves', 'backups', 'planner', 'hostlogs', 'network', 'workloads', 'toolbox')
        for path in ('/api/moves', '/api/deploy/backupjobs', '/api/deploy/snapjobs', '/api/hostlogs', '/api/netdash', '/api/devices',
                     '/api/workloads', '/api/toolbox', '/api/planner/versions'):
            r = c.get(path)
            self.assertEqual(r.status_code, 409, path)
            self.assertTrue(r.get_json()['turned_off'], path)
            self.assertIn('is turned off', r.get_json()['error'])
        self.assertEqual(c.post('/api/moves', json={}).status_code, 409)
        for page in ('/planner', '/logs', '/manage', '/workloads'):
            self.assertEqual(c.get(page).status_code, 404, page)
        # what is always on stays on, among it what Topology reads of the planner
        for path in ('/api/hosts', '/api/planner/hosts', '/api/deploy', '/api/security/posture', '/api/backups', '/api/me'):
            self.assertNotEqual(c.get(path).status_code, 409, path)
        self.assertEqual(c.get('/').status_code, 200)

    def test_it_never_lets_through_what_a_role_may_not_do(self):
        self.turn_off('moves', 'backups', 'hostlogs')
        viewer = self.client('v', 'viewer')
        self.assertEqual(viewer.post('/api/moves', json={}).status_code, 403, 'the permission is checked first')
        search = self.client('s', 'search')
        self.assertEqual(search.get('/api/hostlogs').status_code, 403)
        anon = self.web.test_client()
        self.assertEqual(anon.get('/api/moves').status_code, 401, 'not a word of what is off to someone not signed in')
        self.assertEqual(anon.get('/logs').status_code, 302, 'the sign-in, as for any page')
        self.assertNotIn('data-off', anon.get('/login').get_data(as_text=True))
        self.assertEqual(anon.put('/api/settings/features', json={'off': []}).status_code, 401)
        self.assertEqual(features.off(self.conn), {'moves', 'backups', 'hostlogs'})

    def test_its_background_work_is_not_run_and_runs_again_when_it_is_on(self):
        names = ('netdevice.tick', 'netscan.tick', 'agentguard.tick', 'backupjobs.tick', 'security.tick', 'inframeasure.tick', 'apiread.tick',
                 'tlspeers.tick', 'netdash.tick', 'agentconsole.sweep', 'jobs.catchup')
        patches = {n: mock.patch(f'storageforge_index.{n}', return_value={} if n == 'security.tick' else 0) for n in names}
        mocks = {n: p.start() for n, p in patches.items()}
        for p in patches.values():
            self.addCleanup(p.stop)
        self.turn_off('network', 'agent', 'backups', 'moves')
        self.app.security_pass()
        ran = {n for n, m in mocks.items() if m.called}
        self.assertEqual(ran, {'security.tick', 'inframeasure.tick', 'apiread.tick', 'tlspeers.tick', 'jobs.catchup'})
        self.turn_off()
        self.app.security_pass()
        self.assertEqual({n for n, m in mocks.items() if m.called}, set(names))

    def test_host_logs_turned_off_are_neither_collected_nor_stored_and_are_kept(self):
        now = time.time()
        self.assertEqual(hostlogs.store(self.conn, 'nas', {'lines': [line(1, now - 60, 'before')], 'state': 'ok', 'cut': False}, now), 1)
        c = self.client()
        before = c.get('/api/hostlogs?host=nas').get_json()
        self.assertEqual([e['message'] for e in before['entries']], ['before'])
        self.turn_off('hostlogs')
        self.assertEqual(hostlogs.store(self.conn, 'nas', {'lines': [line(2, now - 30, 'while off')], 'state': 'ok', 'cut': False}, now), 0)
        self.assertIsNone(hostlogs.collect(self.conn, None, 'nas'), 'the scan does not ask for them')
        self.assertEqual(c.get('/api/hostlogs?host=nas').status_code, 409)
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM host_log_lines'), 1, 'what was there is kept')
        self.turn_off()
        self.assertEqual(c.get('/api/hostlogs?host=nas').get_json()['entries'], before['entries'], 'back as it was')

    def test_data_is_kept_and_back_as_it_was(self):
        c = self.client()
        saved = c.post('/api/planner/versions', json={'host': 'planned-01', 'blueprint': design(), 'name': 'first'})
        self.assertEqual(saved.status_code, 201, saved.get_json())
        listed = c.get('/api/planner/versions?host=planned-01')
        self.assertEqual(len(listed.get_json()['versions']), 1)
        self.turn_off('planner')
        self.assertEqual(c.get('/api/planner/versions?host=planned-01').status_code, 409)
        self.assertEqual(c.post('/api/planner/versions', json={'host': 'planned-01', 'blueprint': design()}).status_code, 409)
        self.turn_off()
        self.assertEqual(c.get('/api/planner/versions?host=planned-01').get_json(), listed.get_json(), 'back as it was')


class Rules(Base):
    def test_a_feature_cannot_stay_on_without_what_it_needs(self):
        c = self.client()
        r = c.put('/api/settings/features', json={'off': ['workloads']})
        self.assertEqual(r.status_code, 409)
        self.assertIn('toolbox needs workloads', r.get_json()['error'])
        r = c.put('/api/settings/features', json={'off': ['moves']})
        self.assertIn('backups needs moves', r.get_json()['error'])
        self.assertEqual(features.off(self.conn), set())
        self.turn_off('workloads', 'toolbox')
        r = c.put('/api/settings/features', json={'off': ['workloads']})
        self.assertIn('toolbox needs workloads', r.get_json()['error'], 'nor can it come on alone')
        self.turn_off('toolbox')
        self.assertEqual(features.off(self.conn), {'toolbox'})

    def test_what_still_runs_on_the_hosts_has_to_stop_first(self):
        self.conn.execute("""INSERT INTO schedules (name, host, cron_expr, task_type, task_ref, auth_token_hash, created_at, updated_at, created_by)
                             VALUES ('nightly', 'nas', '0 3 * * *', 'task', '1', 'h', 0, 0, 't')""")
        self.conn.execute("""INSERT INTO agents (host, enabled, state, public_key, fingerprint, counter, updated_at, updated_by)
                             VALUES ('nas', 1, 'running', 'k', 'f', 0, 0, 't')""")
        for jid, method in (('b1', 'backup'), ('m1', 'mirror')):
            self.conn.execute("""INSERT INTO jobs (job_id, name, method, runner_host, source_host, spec_json, paused, deployed_at)
                                 VALUES (:j, :j, :m, 'nas', 'nas', '{}', 0, 1)""", {'j': jid, 'm': method})
        c = self.client()
        st = {f['name']: f for f in c.get('/api/settings/features').get_json()['features']}
        self.assertIn('1 schedule is not paused', st['schedule']['blockers'][0])
        self.assertIn('the agent is on for 1 host', st['agent']['blockers'][0])
        self.assertIn('1 backup job still runs', st['backups']['blockers'][0])
        self.assertIn('1 deployed move job still runs', st['moves']['blockers'][0])
        for name in ('schedule', 'agent'):
            r = c.put('/api/settings/features', json={'off': [name]})
            self.assertEqual(r.status_code, 409, name)
        r = c.put('/api/settings/features', json={'off': ['backups', 'moves']})
        self.assertIn('backups: 1 backup job', r.get_json()['error'])
        self.conn.execute('UPDATE schedules SET paused = 1')
        self.conn.execute('UPDATE agents SET enabled = 0')
        self.conn.execute('UPDATE jobs SET paused = 1')
        self.turn_off('schedule', 'agent', 'backups', 'moves')
        self.conn.execute('UPDATE schedules SET paused = 0')
        self.turn_off('schedule', 'agent', 'backups', 'moves')      # already off: nothing to stop. Its state shows no blocker
        self.assertEqual(self.client().get('/api/settings/features').get_json()['features'][2]['blockers'], [])

    def test_every_api_pattern_is_a_route_and_none_is_a_core_one(self):
        rules = [(r.rule, r.methods) for r in self.web.url_map.iter_rules() if r.rule.startswith('/api/')]
        for name, f in features.SWITCHABLE.items():
            for pattern in f['api']:
                rx = re.compile(pattern)
                hits = [rule for rule, _ in rules if rx.fullmatch(re.sub(r'<[^>]+>', 'x', rule))]
                self.assertTrue(hits, f'{name}: {pattern} matches no route')
            for page in f['pages']:
                self.assertIn(page, [r.rule for r in self.web.url_map.iter_rules()])
        for core in ('/api/planner/design', '/api/planner/hosts', '/api/security/posture', '/api/security/webauthn', '/api/backups', '/api/deploy',
                     '/api/deploy/jobs', '/api/me', '/api/reauth', '/api/settings/features', '/api/hosts', '/api/jobs/report'):
            self.assertIsNone(features.route_feature(core), core)
        self.assertIsNone(features.page_feature('/security'))

    def test_the_installer_s_default_holds_until_something_is_saved(self):
        with mock.patch.dict(os.environ, {'STORAGEFORGE_FEATURES': 'backups,moves,planner'}):
            self.assertEqual(features.off(self.conn), set(features.SWITCHABLE) - {'backups', 'moves', 'planner'})
            st = features.state(self.conn)
            self.assertEqual((st['saved'], st['default']), (False, 'installer'))
            features.save(self.conn, ['agent'], 't')
            self.assertEqual(features.off(self.conn), {'agent'}, 'saved: the setting is what counts')
        everything = set(features.SWITCHABLE)
        for raw, off in (('none', everything), ('all', set()), ('', set()), ('workloads,toolbox', everything - {'workloads', 'toolbox'}),
                         ('toolbox', everything)):           # what it needs is off, so it is too
            with mock.patch.dict(os.environ, {'STORAGEFORGE_FEATURES': raw}):
                self.conn.execute("DELETE FROM settings WHERE key = 'features'")
                self.assertEqual(features.off(self.conn), off, raw)
        self.assertEqual(features._closed({'workloads', 'moves'}), {'workloads', 'toolbox', 'moves', 'backups'})


class CommandLine(Base):
    def run_cli(self, *args):
        with mock.patch('sys.stdout') as out:
            code = cli.main(['--db', f'sqlite:///{self.tmp.name}/idx.db', 'features', *args])
        return code, ''.join(c.args[0] for c in out.write.call_args_list)

    def test_list_set_on_and_off(self):
        code, shown = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn('toolbox\ton\tneeds workloads', shown)
        self.assertEqual(self.run_cli('set', 'backups,moves')[0], 0)
        self.assertEqual(features.off(self.conn), set(features.SWITCHABLE) - {'backups', 'moves'})
        self.assertEqual(self.run_cli('on', 'workloads', 'toolbox')[0], 0)
        self.assertEqual(self.run_cli('off', 'moves', 'backups')[0], 0)
        self.assertEqual(features.off(self.conn), set(features.SWITCHABLE) - {'workloads', 'toolbox'})
        with self.assertRaises(SystemExit) as e:
            self.run_cli('off', 'workloads')
        self.assertIn('toolbox needs workloads', str(e.exception))
        self.assertEqual(json.loads(self.run_cli('--json')[1])['off'], sorted(set(features.SWITCHABLE) - {'workloads', 'toolbox'}))
        rows = [r[0] for r in self.conn.all("SELECT outcome FROM audit_log WHERE action = 'settings.features' ORDER BY audit_id")]
        self.assertEqual(rows, ['ok', 'ok', 'ok', 'denied'])
        self.assertEqual(self.run_cli('set', 'none')[0], 0)
        self.assertEqual(features.off(self.conn), set(features.SWITCHABLE))


class TheUI(unittest.TestCase):
    """Each switch has its words, its CSS rule and its place in the installer; the pages mark what belongs to a feature."""

    def test_each_switch_has_its_words_and_is_hidden_by_the_css(self):
        en = json.loads((STATIC / 'locales' / 'en.json').read_text())
        css = (STATIC / 'components.css').read_text()
        for name in features.SWITCHABLE:
            self.assertIn(f'features.{name}', en)
            self.assertIn(f'features.{name}.about', en)
            self.assertIn(f'html[data-off~="{name}"] [data-feature~="{name}"]', css)

    def test_the_links_and_panels_name_their_feature(self):
        chrome = (STATIC / 'chrome.js').read_text()
        for key, feature in (('planner', 'planner'), ('manage', 'network'), ('workloads', 'workloads'), ('logs', 'hostlogs'), ('moves', 'moves'), ('schedule', 'schedule')):
            self.assertRegex(chrome, rf"\['{key}', '[^']*', t\('page\.{key}'\), (\[[^\]]*\]|'[^']*'), '{feature}'\]")
        index = (STATIC / 'index.html').read_text()
        self.assertIn('data-tab="moves" data-feature="moves"', index)
        self.assertIn('id="deploy-sub-schedule" data-feature="schedule"', index)
        self.assertIn('data-feature="agent"', (STATIC / 'admin.html').read_text())
        self.assertIn('data-sec="features"', (STATIC / 'admin.html').read_text())


if __name__ == '__main__':
    unittest.main()
