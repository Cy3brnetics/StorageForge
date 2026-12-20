"""Controller-run platform API write steps (HF-37, steps_platform.py) across PVE, PBS, TrueNAS, XO, Dockhand, Portainer and Komodo."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import unittest
from unittest import mock

try:
    from test_apiconn import Base, TOKEN
except ImportError:
    from tests.test_apiconn import Base, TOKEN
from storageforge_index import apiconn, apiguide, changes, steps_platform


class PlatformActions(Base):
    def _connect(self, kind: str, name: str, token_id: str, actions: list[str] | None = None,
                 prefix: str | None = None, wrap: bool = True):
        spec = apiconn.KINDS[kind]
        self.fake.prefix = spec['prefix'] if prefix is None else prefix
        self.fake.wrap = wrap
        row = apiconn.add(self.v, self.conn, kind, name, self.fake.url, token_id, TOKEN, 'gabe')
        row = apiconn.pin(self.conn, row['conn_id'], self.fake.fingerprint, 'gabe')
        if actions:
            apiconn.set_actions(self.conn, row['conn_id'], actions)
            row = apiconn.get(self.conn, row['conn_id'])
        return row

    def _run(self, task: dict, mode: str = 'apply', pid: int = 11):
        plan = changes.normalize({'name': 'platform action', 'tasks': [task]})
        plan['id'] = pid
        out = []
        rc = changes.CONTROLLER[task['type']](self.db, self.conn, plan, plan['tasks'][0], mode, 'gabe', out)
        return rc, ''.join(out)

    def _audit_rows(self):
        return self.conn.all("SELECT outcome, target_host, detail_json FROM audit_log WHERE action = 'platform.write' ORDER BY audit_id")

    def test_every_declared_platform_action_has_a_controller_step(self):
        for kind in apiconn.KINDS:
            for action in apiguide.actions(kind):
                step = steps_platform.ACTION_STEPS.get((kind, action))
                self.assertIsNotNone(step, f'missing step for ({kind!r}, {action!r})')
                self.assertIn(step, changes.TYPES)
                self.assertIn(step, changes.CONTROLLER)

    def test_pve_power_snapshot_rollback_and_backup(self):
        snaps = [{'name': 'current', 'description': 'now'}]
        guests = [{'type': 'qemu', 'vmid': 100, 'name': 'db', 'node': 'pve1', 'status': 'running'}]
        stores = [{'type': 'storage', 'storage': 'pbs-main', 'node': 'pve1', 'shared': 1, 'content': 'backup,iso'}]
        self.fake.routes.update({
            '/cluster/resources': lambda req: guests + stores,
            '/nodes/pve1/qemu/100/status/shutdown': lambda req: {'data': 'UPID:pve1:shutdown'},
            '/nodes/pve1/qemu/100/snapshot': lambda req: (
                snaps.append({'name': json.loads(req['body'])['snapname']}) or {'data': 'UPID:pve1:snap'}
                if req['method'] == 'POST' else snaps
            ),
            '/nodes/pve1/qemu/100/snapshot/pre': lambda req: (
                snaps.__setitem__(slice(None), [s for s in snaps if s['name'] != 'pre']) or {'data': 'UPID:pve1:delsnap'}
            ),
            '/nodes/pve1/qemu/100/snapshot/pre/rollback': lambda req: {'data': 'UPID:pve1:rollback'},
            '/nodes/pve1/vzdump': lambda req: {'data': 'UPID:pve1:vzdump'},
        })
        row = self._connect('pve', 'pve-lab', 'storageforge@pve!sf', actions=[])

        # Read-only connection refuses check & run without sending any write
        task_pw = {'id': 't1', 'type': 'api-pve-power', 'host': 'api:pve-lab', 'params': {'vmid': '100', 'op': 'shutdown'}}
        chk = changes.check(self.conn, changes.normalize({'name': 'ro', 'tasks': [task_pw]}))
        self.assertGreater(chk['crit'], 0)
        rc, text = self._run(task_pw, mode='apply')
        self.assertEqual(rc, 1)
        self.assertIn('read', text.lower())
        self.assertFalse(any(r['method'] != 'GET' for r in self.fake.requests))

        # Enable all 4 PVE actions
        apiconn.set_actions(self.conn, row['conn_id'], ['power', 'snapshot', 'rollback', 'backup'])

        # Power: idempotent start when already running
        rc, text = self._run({'id': 't0', 'type': 'api-pve-power', 'host': 'api:pve-lab', 'params': {'vmid': '100', 'op': 'start'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('already running', text)

        # Power: report dry run, then apply shutdown
        rc, text = self._run(task_pw, 'report')
        self.assertEqual(rc, 0)
        self.assertIn('would: shutdown qemu 100', text)
        rc, text = self._run(task_pw, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('UPID:pve1:shutdown', text)

        # Snapshot: create, idempotent re-run, rollback (destructive), delete
        snap_create = {'id': 't2', 'type': 'api-pve-snapshot', 'host': 'api:pve-lab',
                       'params': {'vmid': '100', 'op': 'create', 'snapshot': 'pre', 'vmstate': True}}
        rc, text = self._run(snap_create, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('created snapshot pre', text)
        rc, text = self._run(snap_create, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('already exists', text)

        # Rollback: destructive guard in deploy_items when destructive=False
        rb_task = {'id': 't3', 'type': 'api-pve-rollback', 'host': 'api:pve-lab',
                   'params': {'vmid': '100', 'snapshot': 'pre', 'start': True, 'confirm': 'pre'}}
        rb_plan = changes.normalize({'name': 'rb', 'tasks': [rb_task]})
        items_safe = changes.deploy_items(self.db, self.conn, rb_plan, 'apply', 'gabe', destructive=False)
        out_safe = []
        self.assertEqual(items_safe[0]['work'](self.conn, out_safe), 0)
        self.assertIn('destructive, skipped', ''.join(out_safe))

        rc, text = self._run(rb_task, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('UPID:pve1:rollback', text)

        # Delete snapshot uses DELETE method
        snap_del = {'id': 't4', 'type': 'api-pve-snapshot', 'host': 'api:pve-lab',
                    'params': {'vmid': '100', 'op': 'delete', 'snapshot': 'pre'}}
        rc, text = self._run(snap_del, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('deleted snapshot pre', text)
        self.assertTrue(any(r['method'] == 'DELETE' and r['path'].endswith('/snapshot/pre') for r in self.fake.requests))

        # Backup (vzdump)
        bk_task = {'id': 't5', 'type': 'api-pve-backup', 'host': 'api:pve-lab',
                   'params': {'vmid': '100', 'storage': 'pbs-main', 'mode': 'snapshot', 'compress': 'zstd'}}
        rc, text = self._run(bk_task, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('UPID:pve1:vzdump', text)
        self.assertEqual(len(self._audit_rows()), 5)
        self.assertEqual(self.everywhere(TOKEN), [])

    def test_pbs_restore_test_and_backup(self):
        self.fake.routes.update({
            '/status/datastore-usage': [{'store': 'backups', 'total': 1000, 'used': 200, 'avail': 800}],
            '/admin/datastore/backups/snapshots': [
                {'backup-type': 'vm', 'backup-id': '100', 'backup-time': 1700000100, 'size': 4096},
                {'backup-type': 'vm', 'backup-id': '100', 'backup-time': 1700000500, 'size': 4096},
            ],
            '/admin/datastore/backups/verify': lambda req: {'data': 'UPID:pbs:verify'},
            '/admin/sync/s-offsite/run': lambda req: {'data': 'UPID:pbs:sync'},
            '/pull': lambda req: {'data': 'UPID:pbs:pull'},          # PBS pulls through the top-level POST /pull
        })
        self._connect('pbs', 'pbs-lab', 'storageforge@pbs!sf', actions=['restore-test', 'backup'])

        # Restore test picks latest snapshot when backup_time is omitted
        t_verify = {'id': 't1', 'type': 'api-pbs-restore-test', 'host': 'api:pbs-lab',
                    'params': {'datastore': 'backups', 'backup_type': 'vm', 'backup_id': '100'}}
        rc, text = self._run(t_verify, 'report')
        self.assertEqual(rc, 0)
        self.assertIn('1700000500', text)
        rc, text = self._run(t_verify, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('UPID:pbs:verify', text)

        # Backup sync job
        t_sync = {'id': 't2', 'type': 'api-pbs-backup', 'host': 'api:pbs-lab',
                  'params': {'datastore': 'backups', 'sync_job': 's-offsite'}}
        rc, text = self._run(t_sync, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('UPID:pbs:sync', text)

        # Backup ad-hoc pull
        t_pull = {'id': 't3', 'type': 'api-pbs-backup', 'host': 'api:pbs-lab',
                  'params': {'datastore': 'backups', 'remote': 'dc1', 'remote_store': 'main'}}
        rc, text = self._run(t_pull, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('UPID:pbs:pull', text)
        self.assertEqual(len(self._audit_rows()), 3)

    def test_truenas_snapshot_and_replication(self):
        row = self._connect('truenas', 'tn-lab', 'storageforge', actions=['snapshot'])
        snaps = set()
        calls = []

        class FakeWs:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def clean(self, s):
                return s

            def call(self, method, *params, action=None):
                calls.append((method, params, action))
                if method == 'pool.snapshot.query':
                    sid = params[0][0][2]
                    return [{'id': sid}] if sid in snaps else []
                if method == 'pool.snapshot.create':
                    snaps.add(f'{params[0]["dataset"]}@{params[0]["name"]}')
                    return {'id': f'{params[0]["dataset"]}@{params[0]["name"]}'}
                if method == 'pool.snapshot.delete':
                    snaps.discard(params[0])
                    return True
                if method == 'replication.query':
                    return [{'id': 7, 'name': 'offsite-tank'}] if params[0][0][2] == 7 else []
                if method == 'replication.run':
                    return 99
                raise AssertionError(f'unexpected RPC {method}')

        with mock.patch.object(apiconn, 'open_client', return_value=FakeWs()):
            t_create = {'id': 't1', 'type': 'api-truenas-snapshot', 'host': 'api:tn-lab',
                        'params': {'op': 'create', 'dataset': 'tank/data', 'snapshot': 'pre', 'recursive': True}}
            rc, text = self._run(t_create, 'report')
            self.assertEqual(rc, 0)
            self.assertIn('would: create ZFS snapshot tank/data@pre', text)
            rc, text = self._run(t_create, 'apply')
            self.assertEqual(rc, 0)
            self.assertIn('created ZFS snapshot tank/data@pre', text)
            # Idempotent re-run
            rc, text = self._run(t_create, 'apply')
            self.assertEqual(rc, 0)
            self.assertIn('already exists', text)

            t_del = {'id': 't2', 'type': 'api-truenas-snapshot', 'host': 'api:tn-lab',
                     'params': {'op': 'delete', 'dataset': 'tank/data', 'snapshot': 'pre'}}
            rc, text = self._run(t_del, 'apply')
            self.assertEqual(rc, 0)
            self.assertIn('deleted ZFS snapshot tank/data@pre', text)

            t_rep = {'id': 't3', 'type': 'api-truenas-snapshot', 'host': 'api:tn-lab',
                     'params': {'op': 'replicate', 'task_id': '7'}}
            rc, text = self._run(t_rep, 'apply')
            self.assertEqual(rc, 0)
            self.assertIn('offsite-tank', text)

        write_calls = [(m, a) for m, _, a in calls if a is not None]
        self.assertEqual(write_calls, [
            ('pool.snapshot.create', 'snapshot'),
            ('pool.snapshot.delete', 'snapshot'),
            ('replication.run', 'snapshot'),
        ])
        self.assertEqual(len(self._audit_rows()), 3)
        self.assertEqual(row['kind'], 'truenas')

    def test_xo_snapshot_and_power(self):
        vm_id = 'f07ab729-c0e8-721c-45ec-f11276377030'
        state = {'power_state': 'Running'}
        self.fake.routes.update({
            f'/vms/{vm_id}': lambda req: {'id': vm_id, 'name_label': 'app-01', 'power_state': state['power_state']},
            f'/vms/{vm_id}/actions/snapshot': lambda req: json.dumps('snap-uuid-1'),
            f'/vms/{vm_id}/actions/clean_shutdown': lambda req: (state.__setitem__('power_state', 'Halted') or '{}'),
        })
        self._connect('xo', 'xo-lab', 'storageforge', actions=['snapshot', 'power'], wrap=False)

        rc, text = self._run({'id': 't1', 'type': 'api-xo-snapshot', 'host': 'api:xo-lab',
                              'params': {'vm': vm_id, 'name': 'pre-upgrade'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('snap-uuid-1', text)

        rc, text = self._run({'id': 't2', 'type': 'api-xo-power', 'host': 'api:xo-lab',
                              'params': {'vm': vm_id, 'op': 'clean_shutdown'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('requested clean_shutdown', text)

        # Idempotent second shutdown now that state is Halted
        rc, text = self._run({'id': 't3', 'type': 'api-xo-power', 'host': 'api:xo-lab',
                              'params': {'vm': vm_id, 'op': 'clean_shutdown'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('already halted', text)
        self.assertEqual(len(self._audit_rows()), 2)

    def test_dockhand_portainer_and_komodo_redeploy(self):
        # 1. Dockhand
        self.fake.routes.clear()
        self.fake.routes.update({
            '/environments': [{'id': 1, 'name': 'docker1'}],
            '/stacks': [{'name': 'media', 'status': 'running', 'sourceType': 'git', 'containers': ['plex']}],
            '/stacks/media/redeploy': lambda req: {'ok': True},
        })
        self._connect('dockhand', 'dh-lab', 'storageforge', actions=['redeploy'], wrap=False)
        rc, text = self._run({'id': 't1', 'type': 'api-stack-redeploy', 'host': 'api:dh-lab',
                              'params': {'stack': 'media', 'environment': 'docker1'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertIn('redeployed Dockhand stack media', text)
        self.assertTrue(any(r['method'] == 'POST' and r['path'] == '/api/stacks/media/redeploy?env=1' for r in self.fake.requests))

        # 2. Portainer (git redeploy via PUT, and start via POST)
        self.fake.requests.clear()
        self.fake.routes.clear()
        self.fake.routes.update({
            '/stacks': [{'Id': 42, 'Name': 'media', 'Type': 2, 'EndpointId': 3, 'Status': 1, 'GitConfig': {'URL': 'https://git.lab/media.git'}}],
            '/stacks/42': {'Id': 42, 'Name': 'media', 'GitConfig': {'URL': 'https://git.lab/media.git', 'ReferenceName': 'refs/heads/main'}},
            '/stacks/42/git/redeploy': lambda req: {'Id': 42},
            '/stacks/42/start': lambda req: {'Id': 42},
        })
        self._connect('portainer', 'pt-lab', 'storageforge', actions=['redeploy'], wrap=False)
        rc, text = self._run({'id': 't2', 'type': 'api-stack-redeploy', 'host': 'api:pt-lab',
                              'params': {'stack': 'media', 'mode': 'redeploy'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertTrue(any(r['method'] == 'PUT' and r['path'] == '/api/stacks/42/git/redeploy?endpointId=3' for r in self.fake.requests))
        rc, text = self._run({'id': 't3', 'type': 'api-stack-redeploy', 'host': 'api:pt-lab',
                              'params': {'stack': '42', 'mode': 'start'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertTrue(any(r['method'] == 'POST' and r['path'] == '/api/stacks/42/start?endpointId=3' for r in self.fake.requests))

        # 3. Komodo (DeployStack + Deploy)
        self.fake.requests.clear()
        self.fake.routes.clear()
        self.fake.routes.update({
            '/read/ListStacks': [{'id': 's1', 'name': 'media', 'info': {'server_id': 'srv1', 'state': 'running'}}],
            '/read/ListDeployments': [{'id': 'd1', 'name': 'caddy', 'info': {'server_id': 'srv1', 'state': 'running'}}],
            '/execute/DeployStack': lambda req: {'status': 'Complete'},
            '/execute/Deploy': lambda req: {'status': 'Complete'},
        })
        self._connect('komodo', 'km-lab', 'K-12345678', actions=['redeploy'], wrap=False)
        rc, text = self._run({'id': 't4', 'type': 'api-stack-redeploy', 'host': 'api:km-lab',
                              'params': {'stack': 'media', 'resource': 'stack'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertTrue(any(r['method'] == 'POST' and r['path'] == '/execute/DeployStack' and json.loads(r['body']) == {'stack': 'media'}
                            for r in self.fake.requests))
        rc, text = self._run({'id': 't5', 'type': 'api-stack-redeploy', 'host': 'api:km-lab',
                              'params': {'stack': 'caddy', 'resource': 'deployment'}}, 'apply')
        self.assertEqual(rc, 0)
        self.assertTrue(any(r['method'] == 'POST' and r['path'] == '/execute/Deploy' and json.loads(r['body']) == {'deployment': 'caddy'}
                            for r in self.fake.requests))
        self.assertEqual(len(self._audit_rows()), 5)
        self.assertEqual(self.everywhere(TOKEN), [])


if __name__ == '__main__':
    unittest.main()
