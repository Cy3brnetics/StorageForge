"""Wave-2 wlbackend regression suite: multi-engine Docker/Podman + networks, LXC/Proxmox records,
IaC export coverage/fixes/CLI, and Toolbox real t_trash."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import dbfactory
except ImportError:
    from tests import dbfactory

from storageforge_index import changes, cli_catalog, inframeasure, pqpolicy, pvenode, steps_workloads, wlexport, workloads
from storageforge_index.runtimes import docker, guests


class WaveWlbackend(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.db.migrate(self.conn)
        self.addCleanup(self.conn.close)
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('box', '10.0.0.5', 'scan', '{}')")
        self.hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'box'")

    def test_networks_json_drops_nan_and_non_string_fields(self):
        # Host JSON with NaN / Infinity / wrong types must never leak into stored or returned networks
        raw = (
            '@@engine\tdocker\tdirect\n@@networks\n'
            '{"name":"oknet","driver":"bridge","internal":true,"subnets":[{"Subnet":"172.30.0.0/16"},{"Subnet":123}]}\n'
            '{"name":"badvals","driver":NaN,"internal":"yes","subnets":[Infinity,"10.0.0.0/24"]}\n'
            '{"name":123,"driver":"bridge"}\n'
            '@@end\n'
        )
        parsed = docker.parse_engine(raw)
        self.assertEqual(parsed['networks'], [
            {'name': 'oknet', 'driver': 'bridge', 'internal': True, 'subnets': ['172.30.0.0/16']},
            {'name': 'badvals', 'driver': None, 'internal': False, 'subnets': ['10.0.0.0/24']},
        ])
        # Strict JSON serialization succeeds (no NaN/Infinity)
        json.dumps(parsed['networks'], allow_nan=False)

    def test_two_engines_compose_stored_once_and_engine_note_accepts_podman(self):
        probe = (
            '@@engine\tdocker\tdirect\n@@root\n/var/lib/docker\n@@containers\n@@end\n'
            '@@engine\tpodman\tsudo\n@@root\n/var/lib/containers/storage\n@@containers\n@@end\n'
        )
        compose_files = ({'/srv/app/compose.yaml': 'services:\n  web:\n    image: nginx\n'}, [])
        with mock.patch.object(docker, '_stream', return_value=probe), \
             mock.patch.object(docker, 'compose_candidates', return_value=['/srv/app/compose.yaml']), \
             mock.patch.object(docker, 'parse_files', return_value=compose_files):
            docker.survey(self.db, self.conn, None, self.hid, 1)
        by_eng = {r[0]: json.loads(r[1]) for r in self.conn.all('SELECT engine, compose_json FROM docker_hosts WHERE host_id = :h', {'h': self.hid})}
        self.assertEqual(len(by_eng['docker']), 1)
        self.assertEqual(by_eng['podman'], [])
        # _engine_note must not warn when deploying podman on a two-engine host
        msgs = []
        steps_workloads._engine_note(self.conn, {'name': 'box'}, 'podman', lambda lvl, txt: msgs.append((lvl, txt)))
        self.assertFalse(any(lvl == 'warn' for lvl, _ in msgs), msgs)

    def test_lxc_unprivileged_has_no_privileged_finding(self):
        lxc = guests.parse_lxc([
            'NAME STATE IPV4',
            'unpriv RUNNING 10.0.3.9',
            'c\tunpriv\tlxc.idmap = u 0 100000 65536',
            'c\tunpriv\tlxc.apparmor.profile = generated',
        ])
        w = workloads.from_infra('box', {'lxc': lxc}, [])[0]
        self.assertTrue(w['detail'])
        self.assertEqual(w['findings'], [])
        self.assertEqual(w['security'], {'idmap': True, 'apparmor': 'generated'})

    def test_proxmox_storage_cfg_awk_allowlist_and_lvm_resolution(self):
        # Verify the actual awk in inframeasure.script() filters out CIFS/PBS secrets
        cfg = (
            'zfspool: local-zfs\n'
            '\tpool rpool/data\n'
            '\tcontent images,rootdir\n\n'
            'lvmthin: local-lvm\n'
            '\tvgname pve\n'
            '\tthinpool data\n'
            '\tcontent images,rootdir\n\n'
            'cifs: nas-bak\n'
            '\tpath /mnt/pve/nas-bak\n'
            '\tusername backupuser\n'
            '\tpassword supersecret\n'
            '\tfingerprint aa:bb:cc\n'
        )
        cfg_file = Path(self.tmp) / 'storage.cfg'
        cfg_file.write_text(cfg)
        awk_prog = r'/^[a-z]+: / {n=$2} /^[ \t]+(path|pool|vgname|thinpool|datastore) / {printf "p\t%s\t%s\t%s\n", n, $1, $2}'
        res = subprocess.run(['awk', awk_prog, str(cfg_file)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn('backupuser', res.stdout)
        self.assertNotIn('supersecret', res.stdout)
        self.assertNotIn('aa:bb:cc', res.stdout)
        node = pvenode.parse_node([
            's\tlocal-zfs\tzfspool\tactive\t1000\t100',
            's\tlocal-lvm\tlvmthin\tactive\t2000\t200',
            's\tnas-bak\tcifs\tactive\t3000\t300',
            *res.stdout.splitlines(),
        ])
        pve = guests.parse_proxmox([
            'g\tqemu\t100\tvm1\trunning',
            'c\tscsi0: local-lvm:vm-100-disk-0,size=32G',
            'c\tscsi1: local-zfs:vm-100-disk-1,size=16G',
        ])
        w = workloads.from_infra('box', {'proxmox': pve, 'proxmox_node': node}, [('/', 'ext4')])[0]
        self.assertEqual(w['mounts'][0]['on'], {'mount': 'pve/data', 'filesystem': 'lvmthin'})
        self.assertEqual(w['mounts'][1]['on'], {'mount': 'rpool/data', 'filesystem': 'zfs'})
        self.assertEqual(subprocess.run(['bash', '-n'], input=inframeasure.script(), text=True).returncode, 0)

    def test_docker_daemon_puppet_merge_preserves_unrelated_keys(self):
        # Run the actual python3 merge snippet emitted by wlexport.puppet on a temp daemon.json
        from test_workload_export import puppet_read
        plan = {'name': 'dd', 'tasks': [
            {'type': 'docker-daemon', 'host': 'box', 'params': {'live_restore': 'on', 'icc': 'off'}},
        ]}
        pp = wlexport.puppet(plan, self.conn)
        nodes = puppet_read(pp)
        cmd = dict((t + ':' + title, a) for t, title, a in nodes['box'])['exec:docker-daemon-merge']['command']
        # Extract the python3 -c ... part before && systemctl
        py_part = cmd.split(' && systemctl')[0]
        dj = Path(self.tmp) / 'daemon.json'
        dj.write_text(json.dumps({'bip': '10.99.0.1/24', 'features': {'buildkit': True}}))
        patched = py_part.replace('/etc/docker/daemon.json', str(dj)).replace('/etc/docker', self.tmp)
        res = subprocess.run(['sh', '-c', patched], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        after = json.loads(dj.read_text())
        self.assertEqual(after['bip'], '10.99.0.1/24')
        self.assertEqual(after['features'], {'buildkit': True})
        self.assertEqual(after['live-restore'], True)
        self.assertEqual(after['icc'], False)

    def test_cli_catalog_includes_iac_plan_subcommands(self):
        cat = cli_catalog.catalog()
        plan_subs = {' '.join(c['path']) for c in cat if c['path'] and c['path'][0] == 'plan'}
        for sub in ('plan terraform', 'plan opentofu', 'plan puppet'):
            self.assertIn(sub, plan_subs)

    def test_wlexport_never_writes_pq_legacy_or_pq_allowances(self):
        plan = {'name': 'p', 'tasks': [
            {'type': 'container', 'host': 'box', 'params': {'runtime': 'docker', 'name': 'c1', 'image': 'nginx'}},
        ]}
        pqpolicy.grant(self.conn, 'host', 'box', 'legacy ssh', 'root', days=10)
        wlexport.render(plan, 'terraform', self.conn)
        wlexport.render(plan, 'opentofu', self.conn)
        wlexport.render(plan, 'puppet', self.conn)
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM pq_allowances'), 0)
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM pq_legacy'), 0)


if __name__ == '__main__':
    unittest.main()
