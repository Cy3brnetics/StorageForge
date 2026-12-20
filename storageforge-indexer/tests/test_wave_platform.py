"""The platform API write actions (HF-37) end to end: each step against a real TLS fake of its platform (apifake.py) that answers only
the documented path and records the body it got, the guide and the read-back agreeing with what each step sends, the stage links and
per-object stage buttons of the UI run under node, the actions route, and the platforms command of the CLI."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from signin import sign_in

try:
    from test_apiconn import TOKEN, Base
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_apiconn import TOKEN, Base
from storageforge_index import apiconn, apiguide, apireadback, apixo, changes, steps_platform  # noqa: F401  steps_platform registers the steps

STATIC = Path(__file__).resolve().parent.parent / 'storageforge_index' / 'static'
TN_KEY = '7-Zk3qPw9xLm2Vb8Nc4Rt6Yh1Ju5Fd0Sa7Ge3Wq9Er2Ty6Ui8Op4As1Df5Gh7Jk'


class Steps(Base):
    """A plan step run the way deploy runs it (changes.CONTROLLER), against the fake platform."""

    def connect(self, kind: str, name: str, token_id: str, actions: list[str] | None = None, *, secret: str = TOKEN, wrap: bool = True,
                prefix: str | None = None):
        self.fake.prefix = apiconn.KINDS[kind]['prefix'] if prefix is None else prefix
        self.fake.wrap = wrap
        row = apiconn.add(self.v, self.conn, kind, name, self.fake.url, token_id, secret, 'gabe')
        row = apiconn.pin(self.conn, row['conn_id'], self.fake.fingerprint, 'gabe')
        if actions:
            row = apiconn.set_actions(self.conn, row['conn_id'], actions)
        return row

    def run_step(self, task: dict, mode: str = 'apply'):
        plan = changes.normalize({'name': 'platform action', 'tasks': [task]})
        plan['id'] = 7
        out = []
        rc = changes.CONTROLLER[task['type']](self.db, self.conn, plan, plan['tasks'][0], mode, 'gabe', out)
        return rc, ''.join(out)

    def writes(self):
        return [r for r in self.fake.requests if r['method'] != 'GET']

    def audit(self):
        return [{'outcome': o, 'detail': json.loads(d)} for o, d in
                self.conn.all("SELECT outcome, detail_json FROM audit_log WHERE action = 'platform.write' ORDER BY audit_id")]


class PbsActions(Steps):
    def setUp(self):
        super().setUp()
        self.bodies = []
        self.fake.routes.update({
            '/status/datastore-usage': [{'store': 'backups', 'total': 1000, 'used': 200, 'avail': 800}],
            '/admin/datastore/backups/snapshots': [
                {'backup-type': 'vm', 'backup-id': '100', 'backup-time': 1700000100, 'size': 4096},
                {'backup-type': 'vm', 'backup-id': '100', 'backup-time': 1700000500, 'size': 4096},
            ],
            '/admin/datastore/backups/verify': lambda req: self.bodies.append(('verify', json.loads(req['body']))) or {'data': 'UPID:pbs:verify'},
            '/pull': lambda req: self.bodies.append(('pull', json.loads(req['body']))) or {'data': 'UPID:pbs:pull'},
        })

    def test_a_pull_goes_to_the_top_level_pull_with_the_store_in_its_body(self):
        self.connect('pbs', 'pbs-lab', 'storageforge@pbs!sf', ['backup'])
        rc, text = self.run_step({'id': 't1', 'type': 'api-pbs-backup', 'host': 'api:pbs-lab',
                                  'params': {'datastore': 'backups', 'remote': 'dc1', 'remote_store': 'main', 'namespace': 'prod'}})
        self.assertEqual(rc, 0, text)
        self.assertIn('UPID:pbs:pull', text)
        self.assertEqual(self.bodies, [('pull', {'store': 'backups', 'remote': 'dc1', 'remote-store': 'main', 'ns': 'prod'})])
        self.assertEqual([(r['method'], r['path']) for r in self.writes()], [('POST', '/api2/json/pull')])
        self.assertEqual(self.audit()[0]['detail']['path'], '/pull')

    def test_the_old_invented_path_is_not_what_a_pull_calls(self):
        """A PBS that serves only the real path: had the step kept /admin/datastore/STORE/pull, it would get a 404 and fail here."""
        del self.fake.routes['/pull']
        self.fake.routes['/admin/datastore/backups/pull'] = {'data': 'UPID:pbs:wrong'}
        self.connect('pbs', 'pbs-lab', 'storageforge@pbs!sf', ['backup'])
        rc, text = self.run_step({'id': 't1', 'type': 'api-pbs-backup', 'host': 'api:pbs-lab',
                                  'params': {'datastore': 'backups', 'remote': 'dc1', 'remote_store': 'main'}})
        self.assertEqual(rc, 1)
        self.assertNotIn('UPID:pbs:wrong', text)
        self.assertEqual(self.audit()[0]['outcome'], 'failed')

    def test_the_verify_step_sends_the_latest_snapshot_and_is_named_for_what_it_does(self):
        self.connect('pbs', 'pbs-lab', 'storageforge@pbs!sf', ['restore-test'])
        rc, text = self.run_step({'id': 't1', 'type': 'api-pbs-restore-test', 'host': 'api:pbs-lab',
                                  'params': {'datastore': 'backups', 'backup_type': 'vm', 'backup_id': '100'}})
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.bodies, [('verify', {'backup-type': 'vm', 'backup-id': '100', 'backup-time': 1700000500})])
        spec = changes.TYPES['api-pbs-restore-test']
        self.assertIn('integrity verify', spec['label'])
        self.assertIn('Datastore.Verify', spec['help'])
        self.assertIn('restores nothing', spec['help'])

    def test_a_read_only_connection_sends_no_write(self):
        self.connect('pbs', 'pbs-lab', 'storageforge@pbs!sf', [])
        for task in ({'id': 't1', 'type': 'api-pbs-restore-test', 'host': 'api:pbs-lab', 'params': {'datastore': 'backups', 'backup_type': 'vm', 'backup_id': '100'}},
                     {'id': 't2', 'type': 'api-pbs-backup', 'host': 'api:pbs-lab', 'params': {'datastore': 'backups', 'sync_job': 's-1'}}):
            rc, text = self.run_step(task)
            self.assertEqual(rc, 1)
            self.assertIn('only reads', text)
        self.assertEqual(self.writes(), [])


class PbsGuide(unittest.TestCase):
    """The guide says what the step's endpoint checks, and the read-back takes a token made from the guide as exactly right."""

    def test_verify_needs_datastore_verify_and_a_token_from_the_guide_is_exact(self):
        a = apiguide.GUIDES['pbs']['actions']['restore-test']
        self.assertEqual(a['privs'], ['Datastore.Verify'])
        run = apiguide.action_steps('pbs', 'restore-test')[0]['run']
        self.assertIn('proxmox-backup-manager acl update /datastore/<name> DatastoreReader --auth-id storageforge@pbs', run)
        reader = {'Datastore.Audit': True, 'Datastore.Read': True, 'Datastore.Verify': True}     # what DatastoreReader grants
        self.assertEqual(apireadback.judge('pbs', {'/datastore/backups': reader}, ['restore-test'])['verdict'], 'exact')
        # the same token with the action off: Verify and Read are more than reading needs
        over = apireadback.judge('pbs', {'/datastore/backups': reader}, [])
        self.assertEqual(over['verdict'], 'over')
        self.assertEqual({o['priv'] for o in over['over']}, {'Datastore.Read', 'Datastore.Verify'})
        # a token with only Datastore.Read (what the guide asked for before) cannot verify
        short = apireadback.judge('pbs', {'/datastore/backups': {'Datastore.Audit': True, 'Datastore.Read': True}}, ['restore-test'])
        self.assertEqual(short['verdict'], 'short')
        self.assertIn('Datastore.Verify', short['short'][0]['add'])

    def test_backup_needs_the_datastore_and_the_remote(self):
        a = apiguide.GUIDES['pbs']['actions']['backup']
        self.assertEqual(a['privs'], ['Datastore.Backup', 'Remote.Read'])
        self.assertIn('pull', a['title'])
        step = apiguide.action_steps('pbs', 'backup')[0]
        self.assertIn("proxmox-backup-manager acl update /remote/<remote> RemoteSyncOperator --auth-id 'storageforge@pbs!storageforge'", step['run'])
        self.assertIn("proxmox-backup-manager acl update /datastore/<name> DatastoreBackup --auth-id storageforge@pbs", step['run'])
        self.assertIn('Datastore.Prune', step['say'])
        paths = {'/datastore/backups': {'Datastore.Audit': True, 'Datastore.Backup': True}, '/remote/dc1': {'Remote.Audit': True, 'Remote.Read': True}}
        self.assertEqual(apireadback.judge('pbs', paths, ['backup'])['verdict'], 'exact')
        no_remote = apireadback.judge('pbs', {'/datastore/backups': paths['/datastore/backups']}, ['backup'])
        self.assertEqual(no_remote['verdict'], 'short')
        self.assertIn('Remote.Read', no_remote['short'][0]['add'])


class XoActions(Steps):
    VM = 'f07ab729-c0e8-721c-45ec-f11276377030'

    def setUp(self):
        super().setUp()
        self.bodies, self.state = [], {'power_state': 'Running'}
        vm = self.VM

        def snapshot(req):
            body = json.loads(req['body'])
            self.bodies.append(('snapshot', body))
            # Xen Orchestra names an object by name_label: a body without it makes a snapshot with a name of XO's choosing
            return json.dumps('snap-' + body['name_label']) if 'name_label' in body else (400, 'Bad Request', {'error': 'name_label'})

        self.fake.routes.update({
            f'/vms/{vm}': lambda req: {'id': vm, 'name_label': 'app-01', 'power_state': self.state['power_state']},
            f'/vms/{vm}/actions/snapshot': snapshot,
            f'/vms/{vm}/actions/clean_reboot': lambda req: self.bodies.append(('clean_reboot', req['path'])) or '{}',
        })

    def test_a_snapshot_is_named_by_name_label(self):
        self.connect('xo', 'xo-lab', 'storageforge', ['snapshot'], wrap=False)
        rc, text = self.run_step({'id': 't1', 'type': 'api-xo-snapshot', 'host': 'api:xo-lab', 'params': {'vm': self.VM, 'name': 'pre-upgrade'}})
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.bodies, [('snapshot', {'name_label': 'pre-upgrade'})])
        self.assertIn('snap-pre-upgrade', text)
        self.assertEqual(self.writes()[0]['path'], f'/rest/v0/vms/{self.VM}/actions/snapshot?sync=true')

    def test_every_power_operation_the_step_offers_has_a_guide_privilege(self):
        ops = next(f['options'] for f in changes.TYPES['api-xo-power']['fields'] if f['name'] == 'op')
        priv = {'start': 'vm:start', 'clean_shutdown': 'vm:shutdown:clean', 'clean_reboot': 'vm:reboot:clean'}
        self.assertEqual(set(ops), set(priv))
        guide = apixo.GUIDE['actions']['power']['privs']
        for op in ops:
            self.assertIn(priv[op], guide, op)
        run = ' '.join(apiguide.action_steps('xo', 'power')[0]['run'])
        self.assertIn('"action": "reboot:clean"', run)
        allow = [{'resource': 'vm', 'action': a, 'effect': 'allow', 'selector': None} for a in ('read', 'start', 'shutdown:clean', 'reboot:clean')]
        got = apixo.judge({'permission': 'none'}, allow, ['power'])
        self.assertEqual(got['over'], [], 'a token made from the guide is not counted over')
        # and the reboot itself goes out, with the action on
        self.connect('xo', 'xo-lab', 'storageforge', ['power'], wrap=False)
        rc, text = self.run_step({'id': 't2', 'type': 'api-xo-power', 'host': 'api:xo-lab', 'params': {'vm': self.VM, 'op': 'clean_reboot'}})
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.bodies, [('clean_reboot', f'/rest/v0/vms/{self.VM}/actions/clean_reboot?sync=true')])


class PanelRedeploy(Steps):
    def test_dockhand_with_two_environments_asks_which(self):
        posted = []
        self.fake.routes.update({
            '/environments': [{'id': 1, 'name': 'docker1'}, {'id': 2, 'name': 'docker2'}],
            '/stacks': [{'name': 'media', 'status': 'running', 'sourceType': 'git', 'containers': ['plex']}],
            '/stacks/media/redeploy': lambda req: posted.append(req['path']) or {'ok': True},
        })
        self.connect('dockhand', 'dh-lab', 'storageforge', ['redeploy'], wrap=False)
        rc, text = self.run_step({'id': 't1', 'type': 'api-stack-redeploy', 'host': 'api:dh-lab', 'params': {'stack': 'media'}})
        self.assertEqual(rc, 1)
        self.assertIn('name the environment', text)
        self.assertIn('docker1, docker2', text)
        self.assertEqual(posted, [])
        self.assertFalse(any(r['path'].startswith('/api/stacks?') or r['path'] == '/api/stacks' for r in self.fake.requests),
                         'no stack is looked up without an environment')
        rc, text = self.run_step({'id': 't2', 'type': 'api-stack-redeploy', 'host': 'api:dh-lab', 'params': {'stack': 'media', 'environment': 'docker2'}})
        self.assertEqual(rc, 0, text)
        self.assertEqual(posted, ['/api/stacks/media/redeploy?env=2'])

    def portainer(self, stack: dict, detail: dict | None):
        self.puts = []
        self.fake.routes.update({
            '/stacks': [stack],
            '/stacks/42': detail if detail is not None else (404, 'Not Found', {'message': 'no stack'}),
            '/stacks/42/git/redeploy': lambda req: self.puts.append((req['method'], req['path'], json.loads(req['body']))) or {'Id': 42},
            '/stacks/42/start': lambda req: self.puts.append((req['method'], req['path'], json.loads(req['body']))) or {'Id': 42},
        })
        self.connect('portainer', 'pt-lab', 'storageforge', ['redeploy'], wrap=False)

    def test_portainer_sends_the_stack_its_own_variables_branch_and_credentials_user(self):
        git = {'URL': 'https://git.lab/media.git', 'ReferenceName': 'refs/heads/prod', 'ConfigFilePath': 'compose.yml',
               'Authentication': {'Username': 'deploy', 'Password': ''}}
        self.portainer({'Id': 42, 'Name': 'media', 'Type': 2, 'EndpointId': 3, 'Status': 1, 'GitConfig': git},
                       {'Id': 42, 'Name': 'media', 'EndpointId': 3, 'GitConfig': git, 'Option': {'Prune': True},
                        'Env': [{'name': 'DB_PASSWORD', 'value': 'hunter2-not-for-logs'}, {'name': 'TZ', 'value': 'UTC'}]})
        rc, text = self.run_step({'id': 't1', 'type': 'api-stack-redeploy', 'host': 'api:pt-lab', 'params': {'stack': 'media', 'pull': True}})
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.puts, [('PUT', '/api/stacks/42/git/redeploy?endpointId=3', {
            'env': [{'name': 'DB_PASSWORD', 'value': 'hunter2-not-for-logs'}, {'name': 'TZ', 'value': 'UTC'}],
            'prune': True, 'pullImage': True, 'repositoryReferenceName': 'refs/heads/prod',
            'repositoryAuthentication': True, 'repositoryUsername': 'deploy'})])
        self.assertNotIn('hunter2', text)
        self.assertEqual(self.everywhere('hunter2-not-for-logs'), [], 'the variables are sent, never kept or audited')

    def test_portainer_refuses_to_git_redeploy_a_stack_not_from_git_but_starts_it(self):
        self.portainer({'Id': 42, 'Name': 'media', 'Type': 2, 'EndpointId': 3, 'Status': 2}, None)
        rc, text = self.run_step({'id': 't1', 'type': 'api-stack-redeploy', 'host': 'api:pt-lab', 'params': {'stack': 'media'}})
        self.assertEqual(rc, 1)
        self.assertIn('not deployed from git', text)
        self.assertEqual(self.puts, [])
        rc, text = self.run_step({'id': 't2', 'type': 'api-stack-redeploy', 'host': 'api:pt-lab', 'params': {'stack': 'media', 'mode': 'start'}})
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.puts, [('POST', '/api/stacks/42/start?endpointId=3', {})])

    def test_portainer_sends_nothing_when_it_cannot_read_the_stack_settings(self):
        git = {'URL': 'https://git.lab/media.git', 'ReferenceName': 'refs/heads/main'}
        self.portainer({'Id': 42, 'Name': 'media', 'Type': 2, 'EndpointId': 3, 'Status': 1, 'GitConfig': git}, None)
        rc, text = self.run_step({'id': 't1', 'type': 'api-stack-redeploy', 'host': 'api:pt-lab', 'params': {'stack': 'media'}})
        self.assertEqual(rc, 1)
        self.assertEqual(self.puts, [])


class TrueNasActions(Steps):
    """Over the real WsClient and a real WebSocket, so the client's own guard runs (apiconn.WsClient.call)."""

    def setUp(self):
        super().setUp()
        self.snaps = set()
        self.fake.methods.update({
            'auth.login_ex': lambda p: {'response_type': 'SUCCESS', 'user_info': {'pw_name': 'storageforge', 'privilege': {'roles': {'$set': ['READONLY_ADMIN']}}}},
            'pool.snapshot.query': lambda p: [{'id': p[0][0][2]}] if p[0][0][2] in self.snaps else [],
            'pool.snapshot.create': lambda p: self.snaps.add(f'{p[0]["dataset"]}@{p[0]["name"]}') or {'id': f'{p[0]["dataset"]}@{p[0]["name"]}'},
            'pool.snapshot.delete': lambda p: self.snaps.discard(p[0]) or True,
            'replication.query': lambda p: [{'id': 7, 'name': 'offsite-tank'}] if p[0][0][2] == 7 else [],
            'replication.run': lambda p: 99,
        })

    def tn(self, actions):
        return self.connect('truenas', 'tn-lab', 'storageforge', actions, secret=TN_KEY, wrap=False, prefix='/api/current')

    def written(self):
        return [(c['method'], c['params']) for c in self.fake.calls if not apiconn.WsClient.READ_METHODS.fullmatch(c['method'])]

    def test_snapshot_create_delete_and_replication_reach_truenas_with_their_parameters(self):
        self.tn(['snapshot'])
        create = {'id': 't1', 'type': 'api-truenas-snapshot', 'host': 'api:tn-lab',
                  'params': {'op': 'create', 'dataset': 'tank/data', 'snapshot': 'pre', 'recursive': True}}
        rc, text = self.run_step(create, 'report')
        self.assertEqual(rc, 0, text)
        self.assertIn('would: create ZFS snapshot tank/data@pre', text)
        self.assertEqual(self.written(), [], 'a report writes nothing')
        self.assertEqual(self.run_step(create)[0], 0)
        rc, text = self.run_step(create)
        self.assertIn('already exists', text)
        self.assertEqual(self.run_step({'id': 't2', 'type': 'api-truenas-snapshot', 'host': 'api:tn-lab',
                                        'params': {'op': 'delete', 'dataset': 'tank/data', 'snapshot': 'pre'}})[0], 0)
        rc, text = self.run_step({'id': 't3', 'type': 'api-truenas-snapshot', 'host': 'api:tn-lab', 'params': {'op': 'replicate', 'task_id': '7'}})
        self.assertEqual(rc, 0, text)
        self.assertIn('offsite-tank', text)
        self.assertEqual(self.written(), [('pool.snapshot.create', [{'dataset': 'tank/data', 'name': 'pre', 'recursive': True}]),
                                          ('pool.snapshot.delete', ['tank/data@pre']), ('replication.run', [7])])
        self.assertEqual([r['outcome'] for r in self.audit()], ['ok', 'ok', 'ok'])
        self.assertEqual(self.everywhere(TN_KEY), [])

    def test_without_the_action_nothing_is_written_and_the_client_itself_refuses(self):
        row = self.tn([])
        rc, text = self.run_step({'id': 't1', 'type': 'api-truenas-snapshot', 'host': 'api:tn-lab',
                                  'params': {'op': 'create', 'dataset': 'tank/data', 'snapshot': 'pre'}})
        self.assertEqual(rc, 1)
        self.assertIn('only reads', text)
        chk = changes.check(self.conn, changes.normalize({'name': 'ro', 'tasks': [{'type': 'api-truenas-snapshot', 'host': 'api:tn-lab',
                                                                                   'params': {'op': 'create', 'dataset': 'tank/data', 'snapshot': 'pre'}}]}))
        self.assertEqual(chk['crit'], 1)
        # past the step's own check, the client refuses before anything is sent
        with apiconn.open_client(self.db, self.conn, row) as client:
            with self.assertRaises(apiconn.ReadOnly):
                client.call('pool.snapshot.create', {'dataset': 'tank/data', 'name': 'pre'}, action='snapshot')
            with self.assertRaises(apiconn.ReadOnly):
                client.call('replication.run', 7)
        self.assertEqual(self.written(), [])


class LabMark(Steps):
    def test_every_platform_step_says_it_is_not_lab_tested_except_create_vm(self):
        for t in sorted(set(steps_platform.ACTION_STEPS.values())):
            spec = changes.TYPES[t]
            self.assertTrue(spec.get('platform_api'), t)
            if t == 'xo-vm':
                self.assertNotIn('lab', spec)
                continue
            self.assertEqual(spec['lab'], 'not lab-tested', t)
            self.assertIn('Not lab-tested', spec['help'], t)
        self.assertFalse(changes.TYPES['dir'].get('platform_api'))
        self.connect('pve', 'pve-lab', 'storageforge@pve!sf', ['snapshot'])
        chk = changes.check(self.conn, changes.normalize({'name': 'p', 'tasks': [{'type': 'api-pve-snapshot', 'host': 'api:pve-lab',
                                                                                  'params': {'vmid': '100', 'op': 'create', 'snapshot': 'pre'}}]}))
        self.assertTrue(any(i['level'] == 'note' and i['text'].startswith('not lab-tested') for i in chk['tasks'][0]['items']), chk)



# Loads browser scripts of static/ in node, in one scope, with every name a script uses but does not define answered by a stand-in
# that takes any call or property (the DOM, fetch helpers of other files), then prints the JSON of one expression evaluated in that
# scope. An expression can replace a function a script defines (openTask, renderChanges) to see how it is called.
HARNESS = r"""
const fs = require('fs');
const [files, expr, given] = [JSON.parse(process.argv[2]), process.argv[3], JSON.parse(require('fs').readFileSync(0, 'utf8') || '{}')];   // on stdin: every step type is more than one argument may hold
const stub = new Proxy(function () {}, { get: (t, k) => (k === Symbol.toPrimitive ? () => '' : k === Symbol.iterator ? undefined : stub),
                                          apply: () => stub, construct: () => stub });
const loose = () => new Proxy({}, { get: (t, k) => (k in t ? t[k] : stub) });
const base = { window: loose(), document: loose(), CSS: { escape: (s) => s }, ...given };
const sandbox = new Proxy(base, {
  has: (t, k) => typeof k === 'string',
  get: (t, k) => (k === Symbol.unscopables ? undefined : k in t ? t[k] : k in globalThis ? globalThis[k] : stub),
  set: (t, k, v) => { t[k] = v; return true; },
});
const src = files.map((f) => fs.readFileSync(f, 'utf8')).join('\n;\n');
const run = new Function('sandbox', `with (sandbox) { ${src}\n; return (${expr}); }`);
Promise.resolve(run(sandbox)).then((v) => process.stdout.write(JSON.stringify(v === undefined ? null : v)),
                                   (e) => { console.error(e.stack); process.exit(1); });
"""


@unittest.skipUnless(shutil.which('node'), 'needs node (CI has it)')
class StageUi(unittest.TestCase):
    """The stage links of Admin, Connections, the main page taking one, and the platform buttons on a workload, run as the browser runs
    them (the real scripts), with the page around them stood in for."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix='wave-platform-'))
        cls.harness = cls.dir / 'harness.js'
        cls.harness.write_text(HARNESS)
        cls.types = json.loads(json.dumps(changes.TYPES, default=str))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def js(self, files, expr, **given):
        r = subprocess.run(['node', str(self.harness), json.dumps([str(STATIC / f) for f in files]), expr],
                           input=json.dumps(given), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    PAGE = ['kernel.js', 'router.js', 'changes.js', 'apiconnview.js']
    TAKE = """(async () => {
        const calls = [], notes = [];
        CH.types = TYPES;
        api = async () => ({ json: async () => ({ plans: [] }) });       // kernel.js's getJSON is a const over api()
        can = (perm) => perm === 'plans.edit' && CAN;
        notify = (msg, kind) => notes.push([msg, kind]);
        renderChanges = () => {};
        openTask = (type, host, preset) => calls.push([type, host, preset || null]);
        %s
        await loadChanges();
        return { calls, notes, left: window.CHANGES_LINK_STAGE };
    })()"""

    def test_a_stage_link_on_connections_lands_on_the_step_form_of_the_main_page(self):
        got = self.js(self.PAGE, self.TAKE % """
            const links = vapiStageLinks({ name: 'pve-lab', kind: 'pve', state: 'ok', actions: ['snapshot', 'power'] }, true);
            routeResolvePanel(routeRead(sfParseHash(links[0].href.slice(1))));       // what the main page reads from the URL it opens
        """, TYPES=self.types, CAN=True)
        self.assertEqual(got['calls'], [['api-pve-snapshot', 'api:pve-lab', None]])
        self.assertEqual(got['notes'], [])
        self.assertIsNone(got['left'], 'the link is taken once')
        links = self.js(['kernel.js', 'apiconnview.js'], "vapiStageLinks({ name: 'pve-lab', kind: 'pve', state: 'ok', actions: ['snapshot', 'power'] }, true)")
        self.assertEqual(links, [{'label': 'Stage snapshot…', 'href': '/#/topo/changes?stage=api-pve-snapshot&target=api%3Apve-lab'},
                                 {'label': 'Stage power…', 'href': '/#/topo/changes?stage=api-pve-power&target=api%3Apve-lab'}])

    def test_a_link_opens_only_a_platform_step_on_an_api_host(self):
        platform = sorted(t for t, spec in self.types.items() if spec.get('platform_api'))
        self.assertEqual(platform, sorted(set(steps_platform.ACTION_STEPS.values())))
        bad = [('dir', 'api:pve-lab'), ('drive-wipe', 'api:pve-lab'), ('format', 'api:pve-lab'), ('api-pve-power', 'nas'),
               ('api-pve-power', 'api:'), ('api-pve-power', 'api:Bad_Name'), ('api-pve-power', 'api:a/../b'), ('__proto__', 'api:x'),
               ('constructor', 'api:x'), ('toString', 'api:x'), ('api-pve-power', ['api:x'])]
        expr = ('[GOOD.map(([t, h]) => chStageLink({ type: t, host: h }, TYPES)), BAD.map(([t, h]) => chStageLink({ type: t, host: h }, TYPES)),'
                ' chStageLink(null, TYPES)]')
        good, rejected, none = self.js(['changes.js'], expr, TYPES=self.types, GOOD=[[t, 'api:lab-1'] for t in platform], BAD=bad)
        self.assertEqual(good, [{'type': t, 'host': 'api:lab-1'} for t in platform])
        self.assertEqual(rejected, [None] * len(bad))
        self.assertIsNone(none)
        # the main page taking such a link opens nothing and says why
        got = self.js(self.PAGE, self.TAKE % "window.CHANGES_LINK_STAGE = { type: 'drive-wipe', host: 'api:pve-lab' };", TYPES=self.types, CAN=True)
        self.assertEqual(got['calls'], [])
        self.assertEqual(got['notes'], [['That link does not name a platform action to stage.', 'error']])
        got = self.js(self.PAGE, self.TAKE % "window.CHANGES_LINK_STAGE = { type: 'api-pve-power', host: 'api:pve-lab' };", TYPES=self.types, CAN=False)
        self.assertEqual(got['calls'], [])
        self.assertEqual(got['notes'][0][1], 'error')

    def test_connections_offers_a_stage_link_only_where_one_can_be_used(self):
        expr = """[
            vapiStageLinks({ name: 'pve-lab', kind: 'pve', state: 'ok', actions: ['snapshot'] }, false),
            vapiStageLinks({ name: 'pve-lab', kind: 'pve', state: 'certificate-changed', actions: ['snapshot'] }, true),
            vapiStageLinks({ name: 'pve-lab', kind: 'pve', state: 'ok', actions: [] }, true),
            vapiStageLinks({ name: 'pbs-1', kind: 'pbs', state: 'ok', actions: ['restore-test', 'backup'] }, true).map((l) => l.href),
            vapiStageLinks({ name: 'xo', kind: 'xo', state: 'ok', actions: ['create-vm'] }, true).map((l) => l.href),
        ]"""
        no_edit, cert, none, pbs, xo = self.js(['kernel.js', 'apiconnview.js'], expr)
        self.assertEqual((no_edit, cert, none), ([], [], []))
        self.assertEqual(pbs, ['/#/topo/changes?stage=api-pbs-restore-test&target=api%3Apbs-1', '/#/topo/changes?stage=api-pbs-backup&target=api%3Apbs-1'])
        self.assertEqual(xo, ['/#/topo/changes?stage=xo-vm&target=api%3Axo'])

    def stages(self, w):
        return self.js(['infraview.js'], 'infApiStages(W)', W=w)

    def test_a_workload_offers_the_actions_its_connection_allows(self):
        pve = {'name': 'db', 'vmid': 100, 'state': 'running', 'runtime': 'proxmox',
               'api': {'connection': 'pve-lab', 'platform': 'pve', 'actions': ['power', 'snapshot', 'rollback', 'backup']}}
        got = self.stages(pve)
        self.assertEqual([(s['label'], s['type']) for s in got], [
            ('Power…', 'api-pve-power'), ('Snapshot…', 'api-pve-snapshot'), ('Delete a snapshot…', 'api-pve-snapshot'),
            ('Roll back…', 'api-pve-rollback'), ('Back up now…', 'api-pve-backup')])
        self.assertEqual(got[0]['preset'], {'vmid': '100', 'op': 'shutdown'})
        self.assertEqual(got[2]['preset'], {'vmid': '100', 'op': 'delete'})
        self.assertRegex(got[1]['preset']['snapshot'], r'^sf-\d{4}-\d\d-\d\d$')
        self.assertEqual(self.stages({**pve, 'state': 'stopped', 'api': {**pve['api'], 'actions': ['power']}})[0]['preset'], {'vmid': '100', 'op': 'start'})
        self.assertEqual(self.stages({**pve, 'api': {**pve['api'], 'actions': []}}), [])
        self.assertEqual(self.stages({**pve, 'api': {**pve['api'], 'platform': 'pdm'}}), [], 'a guest read through PDM has no actions')
        xo = self.stages({'name': 'app', 'state': 'halted', 'api': {'connection': 'xo', 'platform': 'xo', 'uuid': 'f07ab729-c0e8-721c-45ec-f11276377030',
                                                                     'actions': ['snapshot', 'power', 'create-vm']}})
        self.assertEqual([(s['type'], s['preset'].get('op')) for s in xo], [('api-xo-snapshot', None), ('api-xo-power', 'start')])
        pt = self.stages({'name': 'plex', 'stack': 'media', 'api': {'connection': 'pt', 'platform': 'portainer', 'environment_id': 3, 'actions': ['redeploy']}})
        self.assertEqual(pt, [{'label': 'Redeploy stack…', 'type': 'api-stack-redeploy', 'preset': {'stack': 'media', 'resource': 'stack', 'environment': '3'}}])
        km = self.stages({'name': 'caddy', 'api': {'connection': 'km', 'platform': 'komodo', 'actions': ['redeploy']}})
        self.assertEqual(km[0]['preset'], {'stack': 'caddy', 'resource': 'deployment'})
        km = self.stages({'name': 'plex', 'stack': 'media', 'api': {'connection': 'km', 'platform': 'komodo', 'environment_id': 'srv1', 'actions': ['redeploy']}})
        self.assertEqual(km[0]['preset'], {'stack': 'media', 'resource': 'stack'})

    def test_a_workload_button_opens_the_step_form_through_the_connection(self):
        expr = """(() => {
            const calls = [];
            el = (tag, attrs, ...kids) => ({ tag, kids: kids.flat() });
            text = (tag, s) => ({ tag, s });
            button = (label, run) => ({ label, run });
            infTable = () => ({});
            can = (perm) => perm === 'plans.edit' && CAN;
            openTask = (type, host, preset) => calls.push([type, host, preset]);
            const box = infWorkloadApi(W);
            const buttons = [];
            const walk = (n) => { if (n && n.run) buttons.push(n); for (const k of (n && n.kids) || []) walk(k); };
            walk(box);
            buttons.forEach((b) => b.run());
            return { labels: buttons.map((b) => b.label), calls };
        })()"""
        w = {'name': 'db', 'vmid': 100, 'state': 'running', 'source': 'api', 'host': 'pve1',
             'api': {'connection': 'pve-lab', 'platform': 'pve', 'actions': ['power', 'backup'], 'differs': []}}
        got = self.js(['infraview.js'], expr, W=w, CAN=True)
        self.assertEqual(got['labels'], ['Power…', 'Back up now…'])
        self.assertEqual(got['calls'], [['api-pve-power', 'api:pve-lab', {'vmid': '100', 'op': 'shutdown'}],
                                        ['api-pve-backup', 'api:pve-lab', {'vmid': '100'}]])
        self.assertEqual(self.js(['infraview.js'], expr, W=w, CAN=False)['labels'], [], 'an account that cannot edit plans gets no buttons')


class WorkloadsCarryActions(Base):
    """GET /api/workloads gives each guest a connection reads the connection's kind and the actions turned on for it."""

    def test_an_api_guest_says_its_connection_and_actions(self):
        from test_apipve import pve_routes
        from storageforge_index import apiread, server, users
        self.fake.routes.update(pve_routes())
        row = self.pinned('pve-lab')
        apiconn.set_actions(self.conn, row['conn_id'], ['power', 'snapshot'])
        apiread.read(self.db, self.conn, apiconn.get(self.conn, row['conn_id']))
        users.create(self.conn, 'alice', 'a long enough password')
        client = server.create_app(server.App(self.db), 's' * 48).test_client()
        sign_in(client, 'alice')
        ws = {w.get('vmid'): w for w in client.get('/api/workloads').json['workloads'] if w.get('runtime') == 'proxmox'}
        self.assertEqual(ws[100]['api']['connection'], 'pve-lab')
        self.assertEqual(ws[100]['api']['platform'], 'pve')
        self.assertEqual(ws[100]['api']['actions'], ['power', 'snapshot'])
        types = client.get('/api/changes/types').json['types']
        self.assertTrue(types['api-pve-power']['platform_api'])
        self.assertEqual(types['api-pve-power']['lab'], 'not lab-tested')
        self.assertNotIn('platform_api', types['dir'])



class CliPlatforms(Base):
    """storageforge-index platforms list / platforms actions NAME, against the same database the web UI uses."""

    def cli(self, *args, code=0):
        from storageforge_index import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {'USER': 'opsadmin'}):
            got = cli.main(['--db', self.db.url, *args])
        self.assertEqual(got, code, err.getvalue() + out.getvalue())
        return out.getvalue() + err.getvalue()

    def audit(self):
        return [(a, o, json.loads(d)) for a, o, d in self.conn.all(
            "SELECT action, outcome, detail_json FROM audit_log WHERE action = 'platform.actions' ORDER BY audit_id")]

    def test_actions_are_listed_added_removed_and_audited(self):
        row = self.pinned('pve-lab')
        self.assertIn('read-only', self.cli('platforms', 'list'))
        listed = json.loads(self.cli('platforms', 'list', '--json'))
        self.assertEqual([(c['name'], c['kind'], c['actions']) for c in listed], [('pve-lab', 'pve', [])])
        out = self.cli('platforms', 'actions', 'pve-lab', '--add', 'snapshot')
        self.assertEqual(apiconn.get(self.conn, row['conn_id'])['actions'], ['snapshot'])
        self.assertIn('VM.Snapshot', out, 'what the action needs on the platform is said when it is turned on')
        self.assertIn('pveum role add StorageForgeSnapshot', out)
        self.cli('platforms', 'actions', 'pve-lab', '--add', 'power,backup', '--remove', 'snapshot')
        self.assertEqual(apiconn.get(self.conn, row['conn_id'])['actions'], ['backup', 'power'])
        self.cli('platforms', 'actions', 'pve-lab', '--set', '')
        self.assertEqual(apiconn.get(self.conn, row['conn_id'])['actions'], [])
        self.assertEqual([(a, o, d['actions'], d['was']) for a, o, d in self.audit()], [
            ('platform.actions', 'ok', ['snapshot'], []), ('platform.actions', 'ok', ['backup', 'power'], ['snapshot']),
            ('platform.actions', 'ok', [], ['backup', 'power'])])
        self.assertIn('actions it can have: backup, power, rollback, snapshot', self.cli('platforms', 'actions', 'pve-lab'))

    def test_an_unknown_action_or_connection_is_refused_and_changes_nothing(self):
        row = self.pinned('pve-lab')
        self.assertIn('has no action create-vm', self.cli('platforms', 'actions', 'pve-lab', '--add', 'create-vm', code=2))
        self.assertIn('has no action bogus', self.cli('platforms', 'actions', 'pve-lab', '--remove', 'bogus', code=2))
        self.assertIn('no platform connection named nope', self.cli('platforms', 'actions', 'nope', '--add', 'power', code=2))
        self.assertEqual(apiconn.get(self.conn, row['conn_id'])['actions'], [])
        self.assertEqual(self.audit(), [])


if __name__ == '__main__':
    unittest.main()
