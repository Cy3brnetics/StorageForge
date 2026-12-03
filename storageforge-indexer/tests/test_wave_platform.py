"""The platform API write actions (HF-37) end to end: each step against a real TLS fake of its platform (apifake.py) that answers only
the documented path and records the body it got, the guide and the read-back agreeing with what each step sends, the stage links and
per-object stage buttons of the UI run under node, the actions route, and the platforms command of the CLI."""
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


if __name__ == '__main__':
    unittest.main()
