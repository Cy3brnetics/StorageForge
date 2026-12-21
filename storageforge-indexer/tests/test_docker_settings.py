"""The engine settings the scan reads (runtimes/docker.py), what is stored of daemon.json, and what the Workloads listing carries."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import workloads
from storageforge_index.runtimes import docker

SETTINGS = json.dumps({'storage_driver': 'overlay2', 'log_driver': 'json-file', 'cgroup_driver': 'systemd', 'live_restore': True,
                       'registry_mirrors': ['https://mirror.example/']})


def probe(engine='docker', settings=SETTINGS, daemon=None, root='/var/lib/docker'):
    """The text the probe prints, as far as the settings go."""
    lines = [f'@@engine\t{engine}\tdirect', '@@root', root, '@@settings', settings]
    if daemon == 'unreadable':
        lines.append('@@daemonjson-unreadable')
    elif daemon is not None:
        lines += ['@@daemonjson', daemon]
    return '\n'.join(lines + ['@@containers', '@@end']) + '\n'


class Parse(unittest.TestCase):
    def test_the_engine_answers_become_settings(self):
        s = docker.parse_engine(probe(daemon=''))['settings']
        self.assertEqual((s['storage_driver'], s['log_driver'], s['cgroup_driver'], s['live_restore'], s['registry_mirrors']),
                         ('overlay2', 'json-file', 'systemd', True, ['https://mirror.example/']))
        self.assertEqual((s['daemon_json'], s['daemon_json_read']), ({}, True))

    def test_only_the_known_keys_of_daemon_json_are_kept(self):
        raw = json.dumps({'hosts': ['tcp://0.0.0.0:2375'], 'tlskey': '/x', 'data-root': '/srv/docker', 'log-opts': {'max-size': '10m'}})
        got = docker.parse_engine(probe(daemon=raw))['settings']
        self.assertEqual(got['daemon_json'], {'data-root': '/srv/docker', 'log-opts': {'max-size': '10m'}})
        self.assertNotIn('tcp://', json.dumps(got))

    def test_secrets_in_log_options_and_mirror_urls_are_masked_before_storing(self):
        raw = json.dumps({'log-driver': 'splunk', 'log-opts': {'splunk-token': 'abc-123', 'splunk-url': 'https://s:8088', 'max-size': '10m', 'X_API_KEY': 'k',
                                                               'password': 'p', 'my-secret': 's'},
                          'registry-mirrors': ['https://bob:hunter2@mirror.example/', 'https://plain.example/']})
        got = docker.parse_engine(probe(daemon=raw, settings=json.dumps({'registry_mirrors': ['https://bob:hunter2@mirror.example/']})))['settings']
        opts = got['daemon_json']['log-opts']
        self.assertEqual((opts['max-size'], opts['splunk-url']), ('10m', 'https://s:8088'))
        for k in ('splunk-token', 'X_API_KEY', 'password', 'my-secret'):
            self.assertEqual(opts[k], '***', k)
        self.assertEqual(got['daemon_json']['registry-mirrors'], ['https://***@mirror.example/', 'https://plain.example/'])
        raw = json.dumps({'log-opts': {'syslog-address': 'tcp://bob:hunter3@logs.example:514', 'max-size': '1m'}})
        opts = docker.parse_engine(probe(daemon=raw))['settings']['daemon_json']['log-opts']
        self.assertEqual((opts['syslog-address'], opts['max-size']), ('tcp://***@logs.example:514', '1m'))
        self.assertEqual(got['registry_mirrors'], ['https://***@mirror.example/'])
        self.assertNotIn('hunter2', json.dumps(got))
        self.assertNotIn('abc-123', json.dumps(got))

    def test_daemon_json_that_is_not_json(self):
        for raw in ('{"data-root": ', '["a"]'):
            got = docker.parse_engine(probe(daemon=raw))['settings']
            self.assertEqual((got['daemon_json'], got['daemon_json_read']), (None, True), raw)
            self.assertTrue(got['daemon_json_error'], raw)

    def test_an_unreadable_daemon_json(self):
        got = docker.parse_engine(probe(daemon='unreadable'))['settings']
        self.assertEqual((got['daemon_json'], got['daemon_json_read']), (None, False))

    def test_podman(self):
        d = docker.parse_engine(probe('podman', json.dumps({'storage_driver': 'overlay', 'log_driver': 'journald', 'cgroup_driver': 'systemd'}),
                                      root='/var/lib/containers/storage'))
        self.assertEqual((d['root_dir'], d['settings']['storage_driver'], d['settings']['daemon_json_read']),
                         ('/var/lib/containers/storage', 'overlay', False))
        self.assertIsNone(d['settings']['live_restore'])

    def test_a_probe_without_settings(self):
        s = docker.parse_engine('@@engine\tdocker\tdirect\n@@root\n/var/lib/docker\n@@end\n')['settings']
        self.assertEqual((s['storage_driver'], s['registry_mirrors'], s['daemon_json_read']), (None, [], False))

    def test_the_probe_reads_daemon_json_with_the_engines_access_and_a_cap(self):
        self.assertIn('@@daemonjson', docker.ENGINE)
        self.assertIn('@@daemonjson-unreadable', docker.ENGINE)
        self.assertIn('65536', docker.ENGINE)
        self.assertIn("S='sudo -n'", docker.ENGINE)

    def read_daemon_json(self, content: bytes) -> str:
        """The probe's own daemon.json block, run by sh against a real file."""
        block = re.search(r'  S=;.*?\n  else echo \'@@daemonjson-unreadable\'; fi', docker.ENGINE, re.S)[0]
        path = Path(tempfile.mkdtemp()) / 'daemon.json'
        self.addCleanup(shutil.rmtree, path.parent)
        path.write_bytes(content)
        block = block.replace('f=/etc/docker/daemon.json', f'f={path}')
        return subprocess.run(['sh', '-c', 'how=direct\n' + block], capture_output=True, text=True, encoding='utf-8').stdout

    def test_the_cap_counts_bytes_not_characters(self):
        two_byte = '{"x": "' + 'é' * 30000 + '"}'              # 60 KB in 30 thousand characters
        self.assertIn('@@daemonjson\n', self.read_daemon_json(two_byte.encode()))
        too_big = '{"x": "' + 'é' * 40000 + '"}'              # 80 KB in 40 thousand characters: over the cap by bytes, under it by characters
        self.assertEqual(self.read_daemon_json(too_big.encode()).strip(), '@@daemonjson-unreadable')

    def test_the_cap_is_the_files_size_with_its_trailing_newlines(self):
        body = b'{"a": "' + b'x' * 65000 + b'"}'
        # 65.6 KB with the newlines: over the cap, which head and a command substitution would have counted as 65,007 and let through
        self.assertEqual(self.read_daemon_json(body + b'\n' * 600).strip(), '@@daemonjson-unreadable')
        self.assertTrue(self.read_daemon_json(body + b'\n').startswith('@@daemonjson\n'))


class Stored(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.db.migrate(self.conn)
        self.addCleanup(self.conn.close)
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas', 'nas', 'scan', '{}')")
        self.hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'nas'")

    def scan(self, text):
        with mock.patch.object(docker, '_stream', return_value=text), mock.patch.object(docker, 'compose_candidates', return_value=[]):
            return docker.survey(self.db, self.conn, None, self.hid, 1)

    def test_a_scan_stores_the_settings_and_the_listing_carries_them(self):
        self.scan(probe(daemon=json.dumps({'data-root': '/srv/docker', 'tlskey': '/x'})))
        got = workloads.listing(self.conn, 'nas')['hosts'][0]['engine_settings']
        self.assertEqual((got['root_dir'], got['storage_driver'], got['daemon_json']), ('/var/lib/docker', 'overlay2', {'data-root': '/srv/docker'}))
        self.assertEqual(got['registry_mirrors'], ['https://mirror.example/'])

    def test_a_row_stored_before_the_settings_existed(self):
        self.conn.execute("INSERT INTO docker_hosts (host_id, engine, access, root_dir, containers_json, volumes_json, compose_json, updated_at) "
                          "VALUES (:h, 'docker', 'direct', '/var/lib/docker', '[]', '[]', '[]', 1)", {'h': self.hid})
        got = workloads.listing(self.conn, 'nas')['hosts'][0]['engine_settings']
        self.assertEqual(got, {'root_dir': '/var/lib/docker'})

    def test_the_migration_added_the_column(self):
        self.assertIsNone(self.conn.scalar('SELECT settings_json FROM docker_hosts'))

    def test_two_engines_on_one_host_both_stored_and_listed(self):
        c_dock = json.dumps({'id': 'aaaa111122223333', 'name': '/web', 'image': 'nginx', 'state': 'running', 'mounts': [], 'labels': {}})
        c_pod = json.dumps({'id': 'bbbb111122223333', 'name': '/worker', 'image': 'alpine', 'state': 'running', 'mounts': [], 'labels': {}})
        d_dock = (f'@@engine\tdocker\tdirect\n@@root\n/var/lib/docker\n@@settings\n{SETTINGS}\n'
                  f'@@containers\n{c_dock}\n@@networks\n'
                  f'{json.dumps({"name": "priv", "driver": "bridge", "internal": True, "subnets": [{"Subnet": "172.20.0.0/16"}]})}\n'
                  f'@@end\n')
        d_pod = (f'@@engine\tpodman\tsudo\n@@root\n/var/lib/containers/storage\n@@settings\n'
                 f'{json.dumps({"storage_driver": "overlay", "log_driver": "journald", "cgroup_driver": "systemd"})}\n'
                 f'@@containers\n{c_pod}\n@@networks\n'
                 f'{json.dumps({"name": "podnet", "driver": "bridge", "internal": False, "subnets": [{"subnet": "10.88.0.0/16"}]})}\n'
                 f'@@end\n')
        self.scan(d_dock + d_pod)
        rows = self.conn.all('SELECT engine, networks_json FROM docker_hosts WHERE host_id = :h ORDER BY engine', {'h': self.hid})
        self.assertEqual([r[0] for r in rows], ['docker', 'podman'])
        views = docker.listing(self.conn, 'nas')
        self.assertEqual([v['engine'] for v in views], ['docker', 'podman'])
        self.assertEqual(views[0]['networks'], [{'name': 'priv', 'driver': 'bridge', 'internal': True, 'subnets': ['172.20.0.0/16']}])
        self.assertEqual(views[1]['networks'], [{'name': 'podnet', 'driver': 'bridge', 'internal': False, 'subnets': ['10.88.0.0/16']}])
        wl = workloads.listing(self.conn, 'nas')
        self.assertEqual({(w['runtime'], w['name']) for w in wl['workloads']}, {('docker', 'web'), ('podman', 'worker')})
        h = wl['hosts'][0]
        self.assertEqual(h['engine'], 'docker')
        self.assertEqual([e['engine'] for e in h['engines']], ['docker', 'podman'])
        self.assertIn('docker', h['runtimes'])
        self.assertIn('podman', h['runtimes'])
        # docker-daemon check on a two-engine host must not refuse as Podman
        from storageforge_index import steps_dockerd
        msgs = []
        steps_dockerd._check(self.conn, None, {'name': 'nas'}, {'live_restore': 'true'}, lambda lvl, txt: msgs.append((lvl, txt)))
        self.assertFalse(any(lvl == 'crit' and 'Podman' in txt for lvl, txt in msgs), msgs)

    def test_networks_internal_flag_marks_container_internal_only(self):
        c1 = json.dumps({'id': 'aaaa111122223333', 'name': '/db', 'image': 'postgres', 'state': 'running', 'mounts': [], 'labels': {}})
        d1 = json.dumps({'id': 'aaaa111122223333', 'network_mode': 'priv', 'ports': {}, 'networks': {'priv': {'IPAddress': '172.20.0.2'}}})
        net = json.dumps({'name': 'priv', 'driver': 'bridge', 'internal': True, 'subnets': [{'Subnet': '172.20.0.0/16'}]})
        text = (f'@@engine\tdocker\tdirect\n@@root\n/var/lib/docker\n@@settings\n{SETTINGS}\n'
                f'@@containers\n{c1}\n@@details\n{d1}\n@@networks\n{net}\n@@end\n')
        self.scan(text)
        w = workloads.listing(self.conn, 'nas')['workloads'][0]
        self.assertTrue(w['internal_only'])
        self.assertTrue(w['networks'][0]['internal'])

    def test_upgrade_from_pre_084_preserves_null_engine_as_empty_string(self):
        import sqlite3
        from storageforge_index.db import MIGRATIONS, Database
        with tempfile.TemporaryDirectory() as td:
            db = Database(f'sqlite:///{td}/up.db')
            conn = db.connect()
            for f in sorted((MIGRATIONS / 'sqlite').glob('*.sql')):
                if int(f.name.split('_')[0]) < 84:
                    conn.raw.executescript(f.read_text())
            conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('h1', 'h1', 'scan', '{}')")
            conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('h2', 'h2', 'scan', '{}')")
            h1 = conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'h1'")
            h2 = conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'h2'")
            conn.execute("INSERT INTO docker_hosts (host_id, engine, compose_json) VALUES (:h, NULL, '[{\"path\":\"/srv/compose.yml\",\"dir\":\"/srv\",\"project\":\"app\",\"services\":[]}]')", {'h': h1})
            conn.execute("INSERT INTO docker_hosts (host_id, engine) VALUES (:h, 'docker')", {'h': h2})
            ran = db.migrate(conn)
            self.assertIn('084_docker_engines.sql', ran)
            self.assertEqual(conn.scalar('SELECT engine FROM docker_hosts WHERE host_id = :h', {'h': h1}), '')
            self.assertEqual(conn.scalar('SELECT networks_json FROM docker_hosts WHERE host_id = :h', {'h': h2}), '[]')
            # Second engine on h2 now succeeds without PK collision
            conn.execute("INSERT INTO docker_hosts (host_id, engine) VALUES (:h, 'podman')", {'h': h2})
            self.assertEqual(conn.scalar('SELECT count(*) FROM docker_hosts WHERE host_id = :h', {'h': h2}), 2)
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("INSERT INTO docker_hosts (host_id, engine) VALUES (:h, '')", {'h': h1})
            conn.close()


class Engine(unittest.TestCase):
    def test_both_docker_and_podman_emit_separate_engine_blocks(self):
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td)
            for name, cid in (('docker', 'dock12345678'), ('podman', 'podm12345678')):
                script = bin_dir / name
                script.write_text(
                    '#!/bin/sh\n'
                    'case "$1" in\n'
                    f'  ps) echo {cid} ;;\n'
                    f'  info) echo "/var/lib/{name}" ;;\n'
                    '  container) echo \'{"id":"' + cid + '","name":"/c-' + name + '","image":"alpine","state":"running","mounts":[],"labels":{}}\' ;;\n'
                    '  network) [ "$2" = ls ] && echo net1 || echo \'{"name":"net1","driver":"bridge","internal":false,"subnets":[]}\' ;;\n'
                    '  volume|images|image|system) ;;\n'
                    'esac\n'
                )
                script.chmod(0o755)
            sudo = bin_dir / 'sudo'
            sudo.write_text('#!/bin/sh\nexit 1\n')
            sudo.chmod(0o755)
            env = {'PATH': f'{bin_dir}:/usr/bin:/bin'}
            res = subprocess.run(['sh', '-c', docker.ENGINE], capture_output=True, text=True, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            engines = docker.parse_engines(res.stdout)
            self.assertEqual([e['engine'] for e in engines], ['docker', 'podman'])
            self.assertEqual(engines[0]['containers'][0]['name'], 'c-docker')
            self.assertEqual(engines[1]['containers'][0]['name'], 'c-podman')


if __name__ == '__main__':
    unittest.main()
