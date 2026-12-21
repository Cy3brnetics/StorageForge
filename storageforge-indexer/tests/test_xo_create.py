"""A VM made on Xen Orchestra through the API connection (CT-09, steps_xo.py): StorageForge's first write through a platform's API, and
its first plan step that runs in the controller. Against the real client and apifake.py's TLS server, as test_apixo.py reads.

What must hold: a connection whose action list does not hold create-vm sends no write; a report sends only GETs; an apply sends one POST,
and a second apply finds the VM by its marker and sends none; a template that names a secret is refused; the token and the cloud config's
text are in no audit row, output or other table; the plan's script carries no line for the step, and its deploy runs it in the controller.

Where the shapes come from: Xen Orchestra's REST API (xo-server rest-api) runs a pool's create_vm action as POST
/rest/v0/pools/POOL/actions/create_vm with name_label, template, boot, cloud_config and network_config, and answers the new VM's id with
?sync=true. CT-13 proves it against sf-xcp."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import time
import unittest
from unittest import mock

try:
    from test_apiconn import Base
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_apiconn import Base
from storageforge_index import apiconn, apiguide, apiread, apixo, changes, cloudinit, cloudinit_store, deploy, engine, steps_xo

TOKEN = 'UlTBEnFeL12XocK-7Qx-DKvOYbPn0eG7Z2oMvOniNjg'
UID = '722d17b9-699b-49d2-8193-be1ac573d3de'
POOL, TPL, HOST1 = 'b7569d99-30f8-178a-7d94-801de3e29b5b', 'f03cd1b0-6f0b-4e22-a3b4-5a8a3f1b2c3d', 'b61a5c92-700e-4966-a13b-00633f03eea8'
NEW = '0b6f1c2e-9d3a-4c5b-8e7f-1a2b3c4d5e6f'
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0b8f8l1bXQpZk9zv3mWm0n5c6bZ1kW0bq8hGxW0aB gabe@laptop'
READS = [{'id': f'p{i}', 'resource': r, 'action': 'read', 'effect': 'allow'} for i, r in enumerate(apixo.RESOURCES)]
CREATE = READS + [{'id': 'pc', 'resource': 'vm', 'action': 'create', 'effect': 'allow', 'selector': f'$pool: {POOL}'}]
WEB = {'note': 'web servers', 'packages': ['nginx'], 'network': {'mode': 'dhcp'},
       'users': [{'name': 'deploy', 'sudo': 'nopasswd', 'ssh_keys': [{'pubkey': KEY}]}]}
SECRET = {'users': [{'name': 'deploy', 'sudo': 'password', 'password_secret': 'web-admin-pw'}]}


class Xo(Base):
    def setUp(self):
        super().setUp()
        self.fake.prefix, self.fake.wrap = '/rest/v0', False
        self.vms = [{'id': 'f07ab729-c0e8-721c-45ec-f11276377030', 'name_label': 'web', 'name_description': '', '$pool': POOL, 'tags': []}]
        self.posts = []

        def create(req):
            self.posts.append(req)
            body = json.loads(req['body'])
            self.vms.append({'id': NEW, 'name_label': body['name_label'], 'name_description': body.get('name_description', ''), '$pool': POOL, 'tags': []})
            return json.dumps(NEW)
        self.fake.routes.update({
            '/users/me': {'permission': 'none', 'name': 'storageforge', 'id': UID},
            '/users/me/acl-privileges': CREATE, '/users/me/authentication_tokens': [],
            '/pools': [{'id': POOL, 'name_label': 'XO Lab', 'master': HOST1}],
            f'/pools/{POOL}': {'id': POOL, 'name_label': 'XO Lab'},
            f'/vm-templates/{TPL}': {'id': TPL, 'name_label': 'Debian 13 cloud', '$pool': POOL},
            '/vms': lambda req: self.vms,
            f'/pools/{POOL}/actions/create_vm': create,
        })
        row = apiconn.add(self.v, self.conn, 'xo', 'xo-lab', self.fake.url, 'storageforge', TOKEN, 'gabe')
        self.row = apiconn.pin(self.conn, row['conn_id'], self.fake.fingerprint, 'gabe')

    def allow(self, on=True):
        apiconn.set_actions(self.conn, self.row['conn_id'], ['create-vm'] if on else [])
        self.row = apiconn.get(self.conn, self.row['conn_id'])

    def task(self, **over):
        p = {'name': 'web-01', 'pool': POOL, 'template': TPL, 'user': 'gabe', 'ssh_key': KEY, 'sudo': 'nopasswd', 'boot': True, **over}
        return {'id': 't1', 'type': 'xo-vm', 'host': 'api:xo-lab', 'params': p}

    def plan(self, *tasks, pid=None):
        body = changes.normalize(changes.prepare(self.conn, {'name': 'xo plan', 'tasks': list(tasks) or [self.task()]}))
        if pid is not None:
            body['id'] = pid
        return body

    def go(self, mode, plan=None):
        plan = plan or self.plan(pid=7)
        out = []
        rc = steps_xo.run(self.db, self.conn, plan, plan['tasks'][0], mode, 'gabe', out)
        return rc, ''.join(out)

    def items(self, plan):
        return changes.check(self.conn, plan)['tasks'][0]['items']

    def no_secret_anywhere(self, *texts):
        for t in texts:
            self.assertNotIn(TOKEN, str(t))
        self.assertNotIn(TOKEN, self.stderr.getvalue())
        self.assertEqual(self.everywhere(TOKEN), [])
        for r in self.fake.requests:
            self.assertNotIn(TOKEN, r['path'])
            self.assertNotIn(TOKEN, r['body'])


class TheAction(Xo):
    def test_create_vm_is_an_action_of_its_own_and_its_guide_narrows_it_to_a_pool(self):
        self.assertIn('create-vm', apiguide.actions('xo'))
        runs = [r for s in apiguide.action_steps('xo', 'create-vm') for r in s['run']]
        self.assertTrue(runs)
        self.assertTrue(all('"resource": "vm", "action": "create"' in r and '"selector": "$pool: POOL-UUID"' in r for r in runs), runs)
        snap = [r for s in apiguide.action_steps('xo', 'snapshot') for r in s['run']]
        self.assertTrue(all('"action": "snapshot"' in r and '"selector": "tags: storageforge"' in r for r in snap), 'the other actions are as they were')

    def test_the_read_back_takes_vm_create_only_when_the_action_is_on(self):
        rb = apiread.read(self.db, self.conn, self.row)['readback']
        self.assertEqual((rb['verdict'], [o['priv'] for o in rb['over']]), ('over', ['vm:create']))
        self.allow()
        self.assertEqual(apiread.read(self.db, self.conn, self.row)['readback']['verdict'], 'exact')

    def test_a_write_names_its_action_and_a_connection_that_only_reads_sends_nothing(self):
        with apiconn.open_client(self.db, self.conn, self.row) as client:
            with self.assertRaises(apiconn.ReadOnly):
                client.act(f'/pools/{POOL}/actions/create_vm', {'name_label': 'x'}, 'create-vm', query={'sync': 'true'})
            with self.assertRaises(apiconn.ReadOnly):
                client.act(f'/pools/{POOL}/actions/create_vm', {'name_label': 'x'}, '')
        self.assertEqual(self.fake.requests, [])
        self.allow()
        with apiconn.open_client(self.db, self.conn, self.row) as client:
            with self.assertRaises(apiconn.ReadOnly, msg='an action the connection holds is for its own write only'):
                client.act(f'/pools/{POOL}/actions/create_vm', {}, 'snapshot')
            self.assertEqual(json.loads(client.act(f'/pools/{POOL}/actions/create_vm', {'name_label': 'x'}, 'create-vm', query={'sync': 'true'})), NEW)
        self.assertEqual([(r['method'], r['path']) for r in self.fake.requests], [('POST', f'/rest/v0/pools/{POOL}/actions/create_vm?sync=true')])
        self.no_secret_anywhere()

    def test_a_write_is_sent_once_even_when_the_answer_is_one_a_read_would_retry(self):
        self.allow()
        self.fake.routes[f'/pools/{POOL}/actions/create_vm'] = (503, 'Service Unavailable', {})
        with apiconn.open_client(self.db, self.conn, self.row) as client, self.assertRaises(apiconn.ApiError):
            client.act(f'/pools/{POOL}/actions/create_vm', {}, 'create-vm')
        self.assertEqual(len(self.fake.requests), 1)


class TheStep(Xo):
    def test_the_check_says_a_connection_that_only_reads_cannot_make_it(self):
        crit = [i['text'] for i in self.items(self.plan()) if i['level'] == 'crit']
        self.assertEqual(crit, [steps_xo.readonly_text('xo-lab')])
        self.assertIn('allow "create VMs" on Connections > xo-lab', crit[0])
        self.allow()
        items = self.items(self.plan())
        self.assertFalse([i for i in items if i['level'] == 'crit'], items)
        self.assertTrue(any('runs in the controller' in i['text'] for i in items))

    def test_a_host_that_is_not_an_xo_connection_is_refused(self):
        for host, why in (('nas', 'api:CONNECTION'), ('api:nope', 'no platform connection named nope')):
            crit = [i['text'] for i in self.items(self.plan({**self.task(), 'host': host})) if i['level'] == 'crit']
            self.assertTrue(any(why in c for c in crit), crit)

    def test_the_check_reads_the_last_read_of_the_connection(self):
        self.allow()
        apiread.read(self.db, self.conn, self.row)
        items = self.items(self.plan(self.task(pool='0' * 8)))
        self.assertTrue(any(i['level'] == 'crit' and 'is not one xo-lab read' in i['text'] for i in items), items)
        items = self.items(self.plan(self.task(name='web')))
        self.assertTrue(any(i['level'] == 'warn' and 'already has a VM named web' in i['text'] for i in items), items)

    def test_a_template_that_names_a_secret_is_refused(self):
        self.allow()
        cloudinit_store.save(self.conn, 'with-pw', SECRET, 'gabe')
        items = self.items(self.plan(self.task(cloudinit='with-pw')))
        self.assertTrue(any(i['level'] == 'crit' and 'Xen Orchestra refuses secrets' in i['text'] and 'config-drive' in i['text'] for i in items), items)
        rc, out = self.go('apply', self.plan(self.task(cloudinit='with-pw'), pid=7))
        self.assertEqual(rc, 1)
        self.assertIn('Xen Orchestra refuses secrets', out)
        self.assertEqual(self.posts, [])

    def test_the_plan_script_carries_no_line_for_it_and_the_playbook_says_so(self):
        self.allow()
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas', 'nas', 'scan', '{}')")
        plan = self.plan(self.task(), {'type': 'dir', 'host': 'nas', 'params': {'path': '/srv/a'}})
        text = changes.script(self.conn, plan)
        self.assertNotIn(' xo-vm ', text)
        self.assertIn("run 2 nas dir 'Create folder /srv/a'", text)
        self.assertIn('runs in the StorageForge controller', text)
        book = changes.ansible(self.conn, plan)
        self.assertNotIn('api:xo-lab', book.split('# inventory.ini')[1])
        self.assertIn('runs in the StorageForge controller', book)


class TheRun(Xo):
    def test_a_report_only_reads(self):
        self.allow()
        rc, out = self.go('report')
        self.assertEqual(rc, 0, out)
        self.assertIn('would: make VM web-01 from Debian 13 cloud in pool XO Lab', out)
        self.assertTrue(self.fake.requests)
        self.assertTrue(all(r['method'] == 'GET' for r in self.fake.requests))
        self.assertEqual(self.posts, [])

    def test_an_apply_makes_one_vm_and_a_second_finds_it(self):
        self.allow()
        cloudinit_store.save(self.conn, 'web-base', WEB, 'gabe')
        plan = self.plan(self.task(cloudinit='web-base'), pid=7)
        rc, out = self.go('apply', plan)
        self.assertEqual(rc, 0, out)
        self.assertIn(f'made VM web-01 ({NEW}) and started it', out)
        self.assertEqual(len(self.posts), 1)
        self.assertEqual(self.posts[0]['path'], f'/rest/v0/pools/{POOL}/actions/create_vm?sync=true')
        body = json.loads(self.posts[0]['body'])
        self.assertEqual({k: body[k] for k in ('name_label', 'template', 'boot')}, {'name_label': 'web-01', 'template': TPL, 'boot': True})
        mark = steps_xo.marker(7, 't1', plan['tasks'][0]['params'])
        self.assertEqual(body['name_description'], steps_xo.description(mark))
        self.assertTrue(body['cloud_config'].startswith('#cloud-config\n'))
        self.assertNotIn('@@SF:', body['cloud_config'])
        import yaml
        doc = yaml.safe_load(body['cloud_config'])
        self.assertEqual([u['name'] for u in doc['users']], ['gabe', 'deploy'], 'the step\'s login comes first')
        for u in doc['users']:
            self.assertRegex(u['hashed_passwd'], cloudinit.CRYPT_HASH.pattern)
            self.assertFalse(u['lock_passwd'])
        self.assertNotEqual(doc['users'][0]['hashed_passwd'], doc['users'][1]['hashed_passwd'])
        self.assertEqual(yaml.safe_load(body['network_config'])['version'], 2)
        self.assertIn('nginx', doc['packages'])
        rows = self.conn.dicts("SELECT action, outcome, target_host, key_fingerprint, detail_json FROM audit_log WHERE action = 'platform.write'")
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]['outcome'], rows[0]['target_host'], rows[0]['key_fingerprint']), ('ok', 'api:xo-lab', self.fake.fingerprint))
        detail = json.loads(rows[0]['detail_json'])
        self.assertEqual((detail['vm'], detail['action'], detail['marker'], detail['cloudinit']), (NEW, 'create-vm', mark, 'web-base v1'))
        self.assertNotIn('cloud_config', detail)
        self.assertNotIn('nginx', rows[0]['detail_json'], 'the audit holds a hash of the cloud config, never its text')
        rc, out = self.go('apply', plan)
        self.assertEqual(rc, 0, out)
        self.assertIn('this step made it, so nothing is made again', out)
        self.assertEqual(len(self.posts), 1)
        self.no_secret_anywhere(out)

    def test_login_only_gives_the_login_account(self):
        self.allow()
        rc, out = self.go('apply')
        self.assertEqual(rc, 0, out)
        import yaml
        doc = yaml.safe_load(json.loads(self.posts[0]['body'])['cloud_config'])
        self.assertEqual(doc['users'][0]['name'], 'gabe')
        self.assertEqual(doc['users'][0]['ssh_authorized_keys'], [KEY])
        self.assertEqual(doc['users'][0]['sudo'], cloudinit.SUDO)
        self.assertNotIn('network_config', json.loads(self.posts[0]['body']))

    def test_a_connection_that_only_reads_makes_nothing_at_apply(self):
        rc, out = self.go('apply')
        self.assertEqual(rc, 1)
        self.assertIn(steps_xo.readonly_text('xo-lab'), out)
        self.assertEqual(self.posts, [])
        self.assertTrue(all(r['method'] == 'GET' for r in self.fake.requests))

    def test_a_refused_write_is_audited_and_stops_the_step(self):
        self.allow()
        self.fake.routes[f'/pools/{POOL}/actions/create_vm'] = (403, 'Forbidden', {})
        rc, out = self.go('apply')
        self.assertEqual(rc, 1)
        self.assertIn('refused the token', out)
        rows = self.conn.dicts("SELECT outcome FROM audit_log WHERE action = 'platform.write'")
        self.assertEqual([r['outcome'] for r in rows], ['denied'])
        self.no_secret_anywhere(out)

    def test_a_template_in_another_pool_or_missing_is_a_conflict(self):
        self.allow()
        self.fake.routes[f'/vm-templates/{TPL}'] = {'id': TPL, 'name_label': 'Debian 13 cloud', '$pool': '1' * 36}
        rc, out = self.go('apply')
        self.assertEqual(rc, 1)
        self.assertIn('is in another pool', out)
        del self.fake.routes[f'/vm-templates/{TPL}']
        rc, out = self.go('apply')
        self.assertEqual(rc, 1)
        self.assertEqual(self.posts, [])


class TheDeploy(Xo):
    def test_the_deploy_runs_it_in_the_controller_in_plan_order(self):
        self.allow()
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas', 'nas', 'scan', '{}')")
        plan = self.plan({**self.task(), 'id': 't1'}, {'type': 'dir', 'host': 'nas', 'params': {'path': '/srv/a'}}, pid=7)
        items = changes.deploy_items(self.db, self.conn, plan, 'report', 'gabe')
        self.assertEqual([(it['host'], 'work' in it, 'script' in it) for it in items], [('api:xo-lab', True, False), ('nas', False, True)])
        only = changes.deploy_items(self.db, self.conn, self.plan(pid=7), 'apply', 'gabe')
        self.assertEqual([it['host'] for it in only], ['api:xo-lab'])
        self.assertIn('on_ok', only[0])

    def test_a_controller_run_is_recorded_and_audited_as_a_run(self):
        self.allow()
        item = changes.deploy_items(self.db, self.conn, self.plan(pid=7), 'apply', 'gabe')[0]
        args = {k: v for k, v in item.items() if k not in ('on_ok', 'on_fail', 'phase')}
        res = deploy.run_in_controller(self.db, actor='gabe', **args)
        self.assertEqual(res['status'], 'ok', res['output'])
        row = self.conn.one('SELECT host, kind, mode, status, output FROM deploy_runs WHERE run_id = :r', {'r': res['run_id']})
        self.assertEqual((row['host'], row['kind'], row['mode'], row['status']), ('api:xo-lab', 'changes', 'apply', 'ok'))
        self.assertIn('made VM web-01', row['output'])
        audit = self.conn.dicts("SELECT action, outcome, target_host FROM audit_log WHERE action IN ('deploy.changes', 'platform.write') ORDER BY audit_id")
        self.assertEqual([(a['action'], a['outcome'], a['target_host']) for a in audit], [('platform.write', 'ok', 'api:xo-lab'), ('deploy.changes', 'ok', 'api:xo-lab')])

    def test_the_engine_runs_a_controller_item_and_rescans_no_host_for_it(self):
        self.allow()
        items = changes.deploy_items(self.db, self.conn, self.plan(pid=7), 'apply', 'gabe')
        rescans = []
        gid = engine.start(self.db, items, 'gabe', after=rescans.append)
        for _ in range(200):
            g = engine.get(self.conn, gid)
            if g and g['state'] != 'running':
                break
            time.sleep(0.05)
        self.assertEqual(g['state'], 'ok', engine.runs(self.conn, gid))
        self.assertEqual(len(self.posts), 1)
        self.assertEqual(rescans, [])
        marks = deploy.deployed(self.conn, kind='changes')
        self.assertEqual([(m['host'], m['ref']) for m in marks], [('api:xo-lab', '7')], 'the plan is marked as ran')


class TheRender(unittest.TestCase):
    VM = {'name': 'web-01', 'user': 'gabe', 'ssh_key': KEY, 'sudo': 'nopasswd'}

    def test_login_only_on_xen_orchestra_is_vm_creates_login_without_a_meta_data(self):
        r = cloudinit.render(None, self.VM, 'xo')
        self.assertEqual(r.files['user-data'], cloudinit.render(None, self.VM, 'vm-create').files['user-data'])
        self.assertIsNone(r.files['meta-data'])
        self.assertEqual(r.slots, ['randhash:gabe'])

    def test_a_template_renders_for_xen_orchestra(self):
        body = cloudinit.check(WEB)[0]
        r = cloudinit.render(body, {**self.VM, 'values': {}, 'keys': {}}, 'xo')
        self.assertIsNone(r.files['meta-data'])
        self.assertIn(b'"nginx"', r.files['user-data'])
        self.assertIsNotNone(r.files['network-config'])
        self.assertIn('Xen Orchestra', [x['system'] for x in cloudinit_store.fits(body)])

    def test_the_hash_of_nothing_made_in_the_controller(self):
        a, b = cloudinit.random_hash(), cloudinit.random_hash()
        self.assertNotEqual(a, b)
        for h in (a, b):
            self.assertRegex(h, rf'\A{cloudinit.CRYPT_HASH.pattern}\Z')
            self.assertEqual(len(h), 3 + 16 + 1 + 86)


if __name__ == '__main__':
    unittest.main()


try:
    import test_security as T
except ImportError:
    from tests import test_security as T


class TheRoute(T.Base):
    def test_a_deploy_of_a_step_the_controller_carries_out_asks_no_host_for_deploy_access(self):
        pid = changes.save_plan(self.conn, {'name': 'xo', 'tasks': [{'type': 'xo-vm', 'host': 'api:xo-lab', 'params': {'name': 'web-01', 'pool': POOL, 'template': TPL}}]}, 'admin1')
        got = []
        with mock.patch.object(deploy, 'start_group', lambda db, items, who, **k: got.append(items) or 'g' * 32):
            r = self.client.post('/api/deploy/start', json={'kind': 'changes', 'ref': pid, 'mode': 'report', 'password': T.PW})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual([(it['host'], 'work' in it) for it in got[0]], [('api:xo-lab', True)])
        with mock.patch.object(deploy, 'start_group', lambda db, items, who, **k: got.append(items) or 'g' * 32):
            pid2 = changes.save_plan(self.conn, {'name': 'xo2', 'tasks': [{'type': 'xo-vm', 'host': 'api:xo-lab', 'params': {'name': 'web-01', 'pool': POOL, 'template': TPL}},
                                                                         {'type': 'dir', 'host': 'pc', 'params': {'path': '/srv/a'}}]}, 'admin1')
            self.add_host('pc', ready=False)
            r = self.client.post('/api/deploy/start', json={'kind': 'changes', 'ref': pid2, 'mode': 'report', 'password': T.PW})
        self.assertEqual((r.status_code, r.get_json().get('hosts')), (409, ['pc']), 'a host of the plan still needs deploy access')
