"""PostgreSQL backups, restore, archive, reset and the server lock, the compose overlay for PostgreSQL, and what retire leaves
behind (the re-audit of 0.6.11, package pg).

Most of it runs anywhere: a Database made from a postgresql:// URL has the dialect the server sees ('postgres'), pg_dump is a
stand-in that records what it was given, and the web routes run through Flask with that Database. RealPg runs pg_dump,
pg_restore and psql against a real server, when STORAGEFORGE_TEST_PG names one (tests/README.md)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from signin import sign_in

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import alerts, authelia, backadopt, backup, cli, mapdesign, reset, retire, server, site, snapjobs, users, vault
from storageforge_index.db import Database

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / 'storageforge_index'
PW = 'StrongPass123!'
SECRET = 'wave pg secret, thrown away with its database ' + 'x' * 10

try:
    import psycopg  # noqa: F401
    HAVE_PSYCOPG = True
except ImportError:
    HAVE_PSYCOPG = False

# A pg_dump that writes what it was given to $PG_STANDIN_LOG, PGPASSWORD on the last line, and an archive to -f, or fails
STANDIN = r'''#!/bin/bash
out=
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do [[ ${args[i]} == -f ]] && out=${args[i+1]}; done
printf '%s\n' "$@" > "$PG_STANDIN_LOG"
printf 'PGPASSWORD=%s\n' "${PGPASSWORD-}" >> "$PG_STANDIN_LOG"
if [[ ${PG_STANDIN_FAIL-} ]]; then
  [[ $out ]] && printf 'half' > "$out"
  echo "pg_dump: error: server version: 16.4; pg_dump version: 15.8 (aborting because of server version mismatch)" >&2
  exit 1
fi
printf 'PGDMP-standin' > "$out"
'''


def pg_database(url='postgresql://svc%40corp:pw@db.lan:5432/sf') -> Database:
    if not HAVE_PSYCOPG:
        raise unittest.SkipTest('psycopg is not installed')
    return Database(url)


class StandIn(unittest.TestCase):
    """A pg_dump stand-in on PATH and a backup folder, both thrown away."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfwavepg-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin, self.backups, self.log = self.tmp / 'bin', self.tmp / 'backups', self.tmp / 'pg_dump.log'
        self.bin.mkdir()
        self.backups.mkdir()
        tool = self.bin / 'pg_dump'
        tool.write_text(STANDIN)
        tool.chmod(0o755)
        env = mock.patch.dict(os.environ, {'PATH': f'{self.bin}:/usr/bin:/bin', 'PG_STANDIN_LOG': str(self.log),
                                           'STORAGEFORGE_BACKUP_DIR': str(self.backups)})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('PG_STANDIN_FAIL', None)
        os.environ.pop('PGPASSWORD', None)

    def no_pg_dump(self):
        (self.bin / 'pg_dump').unlink()
        os.environ['PATH'] = str(self.bin)       # not /usr/bin either, where this machine may have a real one

    def recorded(self) -> list[str]:
        return self.log.read_text().splitlines()


class Dialect(StandIn):
    def test_every_dialect_comparison_names_a_dialect_the_database_has(self):
        """db.py sets 'sqlite' or 'postgres'. A comparison with anything else ('postgresql') is never true, which is how
        PostgreSQL backups fell through to the SQLite path."""
        self.assertEqual(pg_database().dialect, 'postgres')
        self.assertEqual(pg_database('postgres://u@h/d').dialect, 'postgres')
        found = set()
        for f in PKG.rglob('*.py'):
            found |= set(re.findall(r"dialect\s*[!=]=\s*'([^']*)'", f.read_text()))
        self.assertTrue(found)
        self.assertLessEqual(found, {'sqlite', 'postgres'})

    def test_a_backup_of_a_postgres_database_runs_pg_dump_not_the_sqlite_path(self):
        db = pg_database()
        self.assertTrue(backup.supported(db))
        made = backup.create(db, 'essentials', keep=5)
        self.assertTrue(made['path'].endswith('.dump'))
        self.assertEqual(made['dialect'], 'postgres')
        self.assertEqual(Path(made['path']).read_bytes(), b'PGDMP-standin')
        self.assertEqual(stat.S_IMODE(Path(made['path']).stat().st_mode), 0o600)
        self.assertEqual([b['path'] for b in backup.listing()], [made['path']])


class PgDump(StandIn):
    def test_the_password_goes_in_the_environment_and_the_user_is_decoded_once(self):
        backup.create(pg_database('postgresql://svc%40corp:p%2Fw@db.lan:5433/sf?sslmode=require'), 'essentials')
        args = self.recorded()
        self.assertEqual(args[-1], 'PGPASSWORD=p/w')
        dsn = args[-2]
        self.assertNotIn('p/w', ' '.join(args[:-1]))
        self.assertNotIn('p%2Fw', ' '.join(args[:-1]))
        self.assertIn('user=svc@corp', dsn)            # not svc%40corp, nor svc%2540corp
        self.assertIn('host=db.lan', dsn)
        self.assertIn('port=5433', dsn)
        self.assertIn('sslmode=require', dsn)

    def test_a_password_in_the_query_or_a_keyword_string_stays_out_of_argv(self):
        backup.create(pg_database('postgresql://sf@db.lan/sf?password=s3cret'), 'full')
        self.assertEqual(self.recorded()[-1], 'PGPASSWORD=s3cret')
        self.assertNotIn('s3cret', ' '.join(self.recorded()[:-1]))
        dsn, env = backup._pg_dsn_env("host=db.lan user=sf password='se cret' dbname=sf")
        self.assertNotIn('se cret', dsn)
        self.assertEqual(env['PGPASSWORD'], 'se cret')
        self.assertIn('dbname=sf', dsn)

    def test_essentials_hold_the_whole_schema_and_the_data_of_what_a_rescan_cannot_rebuild(self):
        backup.create(pg_database(), 'essentials')
        excluded = {a.split('=', 1)[1] for a in self.recorded() if a.startswith('--exclude-table-data=')}
        self.assertIn('file_records', excluded)
        self.assertIn('mounts', excluded)
        self.assertNotIn('schema_version', excluded)       # it says the schema is there: without it a restore migrates again
        self.assertFalse(excluded & set(backup.ESSENTIAL))
        self.assertNotIn('-t', self.recorded())             # no table left out of the schema: hosts has dependents
        backup.create(pg_database(), 'full')
        self.assertFalse([a for a in self.recorded() if a.startswith('--exclude-table-data')])

    def test_a_failed_pg_dump_is_an_error_with_its_reason_and_leaves_no_part_file(self):
        os.environ['PG_STANDIN_FAIL'] = '1'
        with self.assertRaisesRegex(backup.BackupError, 'server version mismatch'):
            backup.create(pg_database(), 'full')
        self.assertEqual(list(self.backups.iterdir()), [])
        self.assertTrue(issubclass(backup.BackupError, Exception))     # what the routes and the nightly pass catch

    def test_no_pg_dump_is_an_error_not_a_system_exit(self):
        self.no_pg_dump()
        self.assertFalse(backup.supported(pg_database()))
        with self.assertRaisesRegex(backup.BackupError, 'pg_dump not found'):
            backup.create(pg_database(), 'essentials')

    def test_prune_sweeps_part_files_a_dead_backup_left_and_keeps_one_being_written(self):
        stale = self.backups / 'storageforge-essentials-20260101-030000.dump.part'
        fresh = self.backups / 'storageforge-essentials-20260102-030000.dump.part'
        for p in (stale, fresh):
            p.write_bytes(b'x' * 10)
        os.utime(stale, (time.time() - 3 * 3600,) * 2)
        made = backup.create(pg_database(), 'essentials', keep=3)
        self.assertEqual(made['removed'], [str(stale)])
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())


class BackupRouteFailure(unittest.TestCase):
    """A backup that fails answers the request with JSON. Before, an error that was not an Exception left it with no answer."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfwavepg-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.blocked = self.tmp / 'backups'
        self.blocked.write_text('a file where the backup folder should be')
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_BACKUP_DIR': str(self.blocked)})
        env.start()
        self.addCleanup(env.stop)
        self.db = Database(str(self.tmp / 't.db'))
        c = self.db.connect()
        self.db.migrate(c)
        users.create(c, 'admin', PW, role='admin')
        c.close()
        self.client = server.create_app(server.App(self.db), session_secret='s' * 48).test_client()
        self.assertEqual(sign_in(self.client, 'admin').status_code, 200)

    def test_back_up_now_answers_a_failure_with_json_and_audits_it(self):
        r = self.client.post('/api/backups', json={'kind': 'essentials'})
        self.assertEqual(r.status_code, 500)
        self.assertIn('the backup failed', r.get_json()['error'])
        c = self.db.connect()
        try:
            self.assertEqual(c.all("SELECT actor, outcome FROM audit_log WHERE action = 'backup.create'"), [('web:admin', 'failed')])
        finally:
            c.close()


class PgNightly(StandIn):
    def setUp(self):
        super().setUp()
        rows = Database(str(self.tmp / 'rows.db'))
        c = rows.connect()
        rows.migrate(c)
        c.close()
        self.rows = rows
        self.db = pg_database('postgresql://sf:pw@db.lan/sf')
        self.db.connect = rows.connect
        self.db.prune = lambda conn: {}          # retention runs SQL of the dialect, which these rows are not in
        self.app = object.__new__(server.App)
        self.app.db, self.app.scan_db = self.db, self.db
        audit = mock.patch.object(server.App, 'audit', autospec=True)
        self.audited = audit.start()
        self.addCleanup(audit.stop)

    def test_the_nightly_dumps_postgres_and_copies_the_dump_off(self):
        c = self.rows.connect()
        alerts.set_setting(c, 'backup.target', {'host': 'nas', 'path': '/srv/bk'}, 'test')
        c.close()
        with mock.patch.object(backup, 'copy_off') as copied:
            out = self.app.nightly_once()
        self.assertNotIn('error', out)
        self.assertTrue(out['backup']['path'].endswith('.dump'))
        self.assertTrue(Path(out['backup']['path']).exists())
        copied.assert_called_once()
        self.assertEqual(copied.call_args.args[2], out['backup']['path'])
        self.assertEqual(copied.call_args.args[3], {'host': 'nas', 'path': '/srv/bk'})
        self.assertIsNone(out['copy'])
        actions = [(a.args[3], a.args[4]) for a in self.audited.call_args_list]      # (self, conn, actor, action, outcome, ...)
        self.assertIn(('backup.create', 'ok'), actions)
        self.assertIn(('backup.copy', 'ok'), actions)

    def test_a_failing_nightly_dump_is_recorded_and_leaves_nothing_behind(self):
        os.environ['PG_STANDIN_FAIL'] = '1'
        with mock.patch.object(backup, 'copy_off') as copied:
            out = self.app.nightly_once()
        self.assertIn('server version mismatch', out['error'])
        copied.assert_not_called()
        self.assertEqual(list(self.backups.iterdir()), [])


class ComposeOverlay(unittest.TestCase):
    """docker-compose.postgres.yml has to switch the controller to PostgreSQL, in an image that can talk to it."""

    def setUp(self):
        import yaml
        self.base = yaml.safe_load((ROOT / 'docker-compose.yml').read_text())['services']
        self.pg = yaml.safe_load((ROOT / 'docker-compose.postgres.yml').read_text())['services']

    def test_every_variable_an_overlay_sets_is_read_by_storageforge(self):
        import yaml
        code = ' '.join(f.read_text() for f in [*PKG.rglob('*.py'), *(ROOT / 'storageforge_edge').rglob('*.py'), *(ROOT / 'storageforge_files').rglob('*.py'), *(ROOT / 'docker').glob('*.sh')])
        for f in ROOT.glob('docker-compose.*.yml'):
            for name, svc in (yaml.safe_load(f.read_text()).get('services') or {}).items():
                env = svc.get('environment') or {}
                for var in (env if isinstance(env, dict) else [e.split('=', 1)[0] for e in env]):
                    if var.startswith('STORAGEFORGE_'):
                        self.assertIn(var, code, f'{f.name} {name} sets {var}, which nothing reads')

    def test_the_controller_and_admin_use_postgres_from_an_image_built_for_it(self):
        for name in ('storageforge', 'admin'):
            env = self.pg[name]['environment']
            self.assertTrue(env['STORAGEFORGE_DB'].startswith('postgresql://'), name)
            self.assertNotIn('POSTGRES_PASSWORD', env['STORAGEFORGE_DB'])     # in PGPASSWORD, which libpq reads
            self.assertIn('PGPASSWORD', env)
        for name in ('init-secrets', 'storageforge', 'admin'):
            self.assertEqual(self.pg[name]['build']['args']['EXTRAS'], 'postgres', name)
            self.assertEqual(self.pg[name]['image'], 'storageforge-pg:' + __import__('storageforge_index').__version__)
        self.assertIn('@postgres:', self.pg['storageforge']['environment']['STORAGEFORGE_DB'])
        self.assertIn('@127.0.0.1:', self.pg['admin']['environment']['STORAGEFORGE_DB'])

    def test_no_merged_service_has_both_a_network_mode_and_networks(self):
        for name in set(self.base) | set(self.pg):
            merged = {**self.base.get(name, {}), **self.pg.get(name, {})}
            self.assertFalse('network_mode' in merged and 'networks' in merged, name)

    @unittest.skipUnless(shutil.which('docker'), 'needs the docker CLI')
    def test_compose_accepts_the_merged_stack(self):
        res = subprocess.run(['docker', 'compose', '-f', 'docker-compose.yml', '-f', 'docker-compose.postgres.yml', '--profile', 'admin',
                              'config', '--format', 'json'], cwd=ROOT, capture_output=True, text=True, timeout=60,
                             env={**os.environ, 'POSTGRES_PASSWORD': 'x' * 24, 'STORAGEFORGE_AUTH_DOMAIN': 'sf.home.lan'})
        if res.returncode != 0 and 'docker compose' in res.stderr and 'not a docker command' in res.stderr:
            self.skipTest('no compose plugin')
        self.assertEqual(res.returncode, 0, res.stderr)
        services = json.loads(res.stdout)['services']
        self.assertEqual(services['admin']['network_mode'], 'service:postgres')
        self.assertEqual(services['storageforge']['build']['args'], {'EXTRAS': 'postgres'})

    def test_the_postgres_image_installs_the_client(self):
        text = (ROOT / 'Dockerfile').read_text()
        runtime = text[text.index('AS runtime'):]
        self.assertIn('ARG EXTRAS=""', runtime)
        self.assertRegex(runtime, r'if \[ "\$EXTRAS" = postgres \](?: \|\| \[ "\$EXTRAS" = postgres-mcp \])?; then\s*\\\s*apk add --no-cache postgresql-\d+-client')


class RetireLeftovers(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfwavepg-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 't.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def host(self, name):
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES (:h, :h, 'scan', '{}')", {'h': name})

    def keys(self, host):
        return [snapjobs._probe_key(host), backadopt._probe_key(host), backadopt._look_key(host)]

    def stored(self, keys):
        return [k for k in keys if self.conn.scalar('SELECT 1 FROM settings WHERE key = :k', {'k': k})]

    def test_the_probe_settings_keyed_by_the_short_name_go_unless_another_host_shares_it(self):
        self.host('nas.lan')
        self.host('nas.office')
        self.host('Pi')
        for h in ('nas.lan', 'Pi'):
            for k in self.keys(h):
                alerts.set_setting(self.conn, k, [{'name': 'x'}], 'test')
        self.assertEqual(self.keys('nas.lan'), ['snapjobs.probe.nas', 'backupjobs.probe.nas', 'backupjobs.look.nas'])
        retire.retire(self.conn, 'nas.lan')
        self.assertEqual(self.stored(self.keys('nas.lan')), self.keys('nas.lan'))     # nas.office has them too
        retire.retire(self.conn, 'nas.office')
        self.assertEqual(self.stored(self.keys('nas.lan')), [])
        retire.retire(self.conn, 'Pi')
        self.assertEqual(self.stored(self.keys('Pi')), [])

    def design(self, name, members):
        return mapdesign.save_design(self.conn, {'name': name, 'doc': {'hosts': [{'name': m, 'planned': True} for m in members]}},
                                     'test')['id']

    def test_a_retired_host_leaves_every_group_design_and_the_planner(self):
        self.host('nas')
        self.host('pc')
        fleet, other, solo = self.design('fleet', ['nas', 'pc']), self.design('other', ['pc']), self.design('solo', ['NAS'])
        before = {i: self.conn.scalar('SELECT updated_at FROM map_designs WHERE id = :i', {'i': i}) for i in (fleet, other, solo)}
        out = retire.retire(self.conn, 'nas')
        self.assertEqual(out['group_designs'], 2)
        self.assertEqual([m['name'] for m in mapdesign.get_design(self.conn, fleet)['doc']['hosts']], ['pc'])
        self.assertEqual(mapdesign.get_design(self.conn, solo)['doc']['hosts'], [])
        self.assertEqual([m['name'] for m in mapdesign.get_design(self.conn, other)['doc']['hosts']], ['pc'])
        for i, at in before.items():
            self.assertEqual(self.conn.scalar('SELECT updated_at FROM map_designs WHERE id = :i', {'i': i}), at)
        self.assertEqual(self.conn.all("SELECT hostname FROM host_design_inputs WHERE lower(hostname) = 'nas'"), [])

        # and the planner lists only what is left
        users.create(self.conn, 'admin', PW, role='admin')
        web = server.create_app(server.App(self.db), session_secret='s' * 48)
        client = web.test_client()
        self.assertEqual(sign_in(client, 'admin').status_code, 200)
        listed = client.get('/api/planner/hosts').get_json()
        names = [h['host'] for h in (listed['hosts'] if isinstance(listed, dict) else listed)]
        self.assertNotIn('nas', [n.lower() for n in names])
        self.assertIn('pc', names)

    def test_keeping_the_design_keeps_the_group_designs(self):
        self.host('nas')
        fleet = self.design('fleet', ['nas'])
        out = retire.retire(self.conn, 'nas', keep_design=True)
        self.assertNotIn('group_designs', out)
        self.assertEqual([m['name'] for m in mapdesign.get_design(self.conn, fleet)['doc']['hosts']], ['nas'])


PG_TOOLS = all(shutil.which(t) for t in ('pg_dump', 'pg_restore', 'psql'))
OLD = 'old-secret-' + 'o' * 40


def private_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())


class PgSite(unittest.TestCase):
    """A site in a real PostgreSQL database: Client A, its vault with one key bound to nas-*, and the host nas with a mount."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfwavepg-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data, self.secrets, self.archive = self.tmp / 'data', self.tmp / 'secrets', self.tmp / 'archive'
        for d in (self.data, self.secrets, self.archive):
            d.mkdir()
        self.secret_file = self.secrets / 'vault_secret'
        self.secret_file.write_text(OLD)
        self.secret_file.chmod(0o400)
        self.secrets.chmod(0o500)
        self.addCleanup(self.secrets.chmod, 0o700)
        self.backups = self.data / 'backups'
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_DATA_DIR': str(self.data), 'STORAGEFORGE_BACKUP_DIR': str(self.backups),
                                           'STORAGEFORGE_VAULT_SECRET_FILE': str(self.secret_file),
                                           'STORAGEFORGE_IMPORT_DIR': str(self.tmp / 'keys')})
        env.start()
        self.addCleanup(env.stop)
        for k in ('STORAGEFORGE_VAULT_SECRET', 'STORAGEFORGE_VAULT_NEW_SECRET'):
            os.environ.pop(k, None)
        for target, values in ((vault.KDF_DEFAULTS, {'time_cost': 1, 'memory_kib': 8192, 'lanes': 1}),
                               (backup.ENC_KDF, {'time_cost': 1, 'memory_kib': 8192, 'lanes': 1})):
            p = mock.patch.dict(target, values)
            p.start()
            self.addCleanup(p.stop)
        self.db = self.site(self, 'Client A')
        self.sql("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas', 'nas', 'scan', '{}')")
        hid = self.sql("SELECT host_id FROM hosts WHERE hostname = 'nas'")[0][0]
        self.sql("""INSERT INTO mounts (host_id, mount_point, source, filesystem_type, total_bytes, used_bytes, scan_state, mount_options)
                    VALUES (:h, '/', '/dev/sda1', 'ext4', 1, 1, 'indexed', 'rw')""", {'h': hid})

    def site(self, case, name, db=None):
        db = db or dbfactory.make(case, self.tmp / f'{name}.db')
        conn = db.connect()
        try:
            db.migrate(conn)
            v = vault.Vault(db, conn, OLD.encode())
            v.init()
            with v.unlock() as u:
                u.add_key(f'{site.slug(name)}-key', private_pem())
                u.bind(f'{site.slug(name)}-key', 'nas-*', 'root')
            site.ensure(conn)
            site.rename(conn, name, 'test')
        finally:
            conn.close()
        return db

    def sql(self, query, params=None, db=None):
        conn = (db or self.db).connect()
        try:
            if query.lstrip().upper().startswith('SELECT'):
                return conn.all(query, params or {})
            conn.execute(query, params or {})
            return None
        finally:
            conn.close()

    def admin(self):
        conn = self.db.connect()
        try:
            users.create(conn, 'admin', PW, role='admin')
        finally:
            conn.close()

    def hosts(self, db=None):
        return [h for (h,) in self.sql('SELECT hostname FROM hosts ORDER BY hostname', db=db)]



@unittest.skipUnless(dbfactory.PG and PG_TOOLS, 'needs STORAGEFORGE_TEST_PG and pg_dump, pg_restore and psql')
class RealPg(PgSite):
    """Backups, restore and the server lock against a real PostgreSQL server. A restore takes the server a few seconds (it
    makes the whole schema again), so archive and reset are a class of their own, which the runner can run beside this one."""

    def test_an_essentials_backup_restores_keys_and_hosts_and_keeps_what_was_there(self):
        made = backup.create(self.db, 'essentials')
        self.assertTrue(made['path'].endswith('.dump'))
        self.sql("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('pc', 'pc', 'scan', '{}')")
        r = backup.restore(self.db, made['path'])
        self.assertEqual(r['keys'], 1)
        self.assertEqual(r['files'], 0)
        self.assertIsNone(r['warning'])
        self.assertEqual(self.hosts(), ['nas'])
        self.assertEqual(self.sql('SELECT count(*) FROM mounts')[0][0], 0)       # rebuilt by the next scan
        conn = self.db.connect()
        with vault.Vault(self.db, conn, OLD.encode()).unlock() as v:
            self.assertEqual([k['name'] for k in v.list_keys()], ['client-a-key'])
            self.assertTrue(vault.AuditLog(self.db, conn, v.audit_key).verify()[0])
        self.assertEqual(site.name(conn), 'Client A')
        self.assertFalse(self.db.migrate(conn))              # the schema is whole: nothing left to apply
        conn.close()
        # what was there before is a full dump, which restores in its turn
        self.assertRegex(r['previous'], r'storageforge-pre-restore-\d{8}-\d{6}\w?\.dump$')
        backup.restore(self.db, r['previous'])
        self.assertEqual(self.hosts(), ['nas', 'pc'])
        self.assertEqual(self.sql('SELECT count(*) FROM mounts')[0][0], 1)

    def test_a_full_backup_restores_everything(self):
        made = backup.create(self.db, 'full')
        self.sql("DELETE FROM mounts")
        r = backup.restore(self.db, made['path'])
        self.assertEqual(r['keys'], 1)
        self.assertEqual(self.sql('SELECT count(*) FROM mounts')[0][0], 1)

    def test_an_encrypted_copy_restores(self):
        made = backup.create(self.db, 'essentials')
        sealed = self.tmp / (Path(made['path']).name + backup.ENC_SUFFIX)
        with mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET}):
            sealed.write_bytes(b''.join(backup.encrypted(made['path'], SECRET.encode())))
            self.sql("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('pc', 'pc', 'scan', '{}')")
            self.assertEqual(backup.restore(self.db, str(sealed))['keys'], 1)
        self.assertEqual(self.hosts(), ['nas'])
        self.assertEqual([p.name for p in self.backups.glob('.restore-*')], [])

    def test_a_running_server_refuses_the_restore(self):
        made = backup.create(self.db, 'essentials')
        self.sql("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('pc', 'pc', 'scan', '{}')")
        lock = reset.hold_server_lock(self.db)
        try:
            with self.assertRaisesRegex(SystemExit, 'server is running'):
                backup.restore(self.db, made['path'])
            with self.assertRaisesRegex(SystemExit, 'server is running'):
                reset.hold_server_lock(self.db)
        finally:
            lock.close()
        self.assertEqual(self.hosts(), ['nas', 'pc'])
        reset.hold_server_lock(self.db).close()           # free again once the server is gone

    def test_another_sites_backup_is_refused(self):
        other = self.site(self, 'Client Z')
        made = backup.create(other, 'essentials')
        with self.assertRaisesRegex(backup.BackupError, 'Client Z'):
            backup.restore(self.db, made['path'])
        self.assertEqual(self.hosts(), ['nas'])
        self.assertEqual(list(self.backups.glob('storageforge-pre-restore-*')), [])

    def test_a_failure_part_way_rolls_the_whole_restore_back(self):
        made = backup.create(self.db, 'essentials')
        self.sql("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('pc', 'pc', 'scan', '{}')")
        # a psql that runs the whole restore, then meets an error at its end, inside the same transaction
        bin_ = self.tmp / 'bin'
        bin_.mkdir()
        (bin_ / 'psql').write_text(f'#!/bin/bash\nexec {shutil.which("psql")} "$@" -c "SELECT 1/0"\n')
        (bin_ / 'psql').chmod(0o755)
        with mock.patch.dict(os.environ, {'PATH': f'{bin_}:{os.environ["PATH"]}'}):
            with self.assertRaisesRegex(backup.BackupError, 'rolled back'):
                backup.restore(self.db, made['path'])
        self.assertEqual(self.hosts(), ['nas', 'pc'])
        self.assertEqual(self.sql('SELECT count(*) FROM mounts')[0][0], 1)
        self.assertEqual(self.sql('SELECT count(*) FROM ssh_keys')[0][0], 1)

    def test_a_sqlite_backup_or_anything_else_is_refused(self):
        lite = Database(str(self.tmp / 'lite.db'))
        conn = lite.connect()
        lite.migrate(conn)
        conn.close()
        with self.assertRaisesRegex(backup.BackupError, 'not a pg_dump archive'):
            backup.restore(self.db, str(self.tmp / 'lite.db'))
        self.assertEqual(self.hosts(), ['nas'])

    def test_a_restore_into_an_empty_database_and_other_tables_are_left_alone(self):
        made = backup.create(self.db, 'essentials')
        empty = dbfactory.make(self, self.tmp / 'empty.db', empty=True)
        conn = empty.connect()
        conn.execute('CREATE TABLE not_ours (x integer)')
        conn.execute('INSERT INTO not_ours VALUES (7)')
        conn.close()
        r = backup.restore(empty, made['path'])
        self.assertEqual(r['keys'], 1)
        self.assertIsNone(r['previous'])
        self.assertEqual(self.hosts(empty), ['nas'])
        self.assertEqual(self.sql('SELECT x FROM not_ours', db=empty), [(7,)])
        backup.restore(empty, made['path'])                   # and over itself, its own site
        self.assertEqual(self.sql('SELECT x FROM not_ours', db=empty), [(7,)])

    def test_the_command_line_restore_reports_what_came_back(self):
        made = backup.create(self.db, 'essentials')
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(['--db', self.db.url, 'restore', made['path'], '--yes']), 0)
        self.assertIn('1 key(s), 0 indexed files', out.getvalue())
        self.assertIn('Previous database kept as ', out.getvalue())
        with self.assertRaisesRegex(SystemExit, 'error: .*not a pg_dump archive'):
            cli.main(['--db', self.db.url, 'restore', str(self.secret_file), '--yes'])

    def test_back_up_now_and_the_nightly_on_postgres(self):
        self.admin()
        app = server.App(self.db)
        client = server.create_app(app, session_secret='s' * 48).test_client()
        self.assertEqual(sign_in(client, 'admin').status_code, 200)
        r = client.post('/api/backups', json={'kind': 'full'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(r.get_json()['path'].endswith('.dump'))
        with mock.patch.object(backup, 'copy_off') as copied:
            self.assertEqual(client.put('/api/backups/target', json={'host': 'nas', 'path': '/srv/bk', 'password': PW}).status_code, 200)
            out = app.nightly_once()
        self.assertNotIn('error', out)
        self.assertTrue(out['backup']['path'].endswith('.dump'))
        self.assertEqual(copied.call_args.args[2], out['backup']['path'])
        made = backup.listing()
        self.assertEqual(sorted(b['kind'] for b in made), ['essentials', 'full'])

    def standin_path(self, fail):
        bin_ = self.tmp / 'standin'
        bin_.mkdir(exist_ok=True)
        (bin_ / 'pg_dump').unlink(missing_ok=True)
        if fail:
            (bin_ / 'pg_dump').write_text(STANDIN)
            (bin_ / 'pg_dump').chmod(0o755)
        return {'PATH': str(bin_), 'PG_STANDIN_LOG': str(self.tmp / 'log'), 'PG_STANDIN_FAIL': '1'}

    def test_the_backup_routes_when_pg_dump_fails_or_is_missing(self):
        self.admin()
        client = server.create_app(server.App(self.db), session_secret='s' * 48).test_client()
        self.assertEqual(sign_in(client, 'admin').status_code, 200)
        with mock.patch.dict(os.environ, self.standin_path(fail=True)):
            r = client.post('/api/backups', json={'kind': 'essentials'})
        self.assertEqual(r.status_code, 500)
        self.assertIn('server version mismatch', r.get_json()['error'])
        self.assertEqual(self.sql("SELECT outcome FROM audit_log WHERE action = 'backup.create' ORDER BY audit_id DESC LIMIT 1"), [('failed',)])
        self.assertEqual([p for p in self.backups.iterdir() if p.name.endswith('.part')], [])
        with mock.patch.dict(os.environ, self.standin_path(fail=False)):       # no pg_dump at all
            got = client.get('/api/backups').get_json()
            self.assertTrue(got['external'])
            self.assertEqual(got['dialect'], 'postgres')
            self.assertEqual(client.put('/api/backups/target', json={'host': 'nas', 'path': '/srv/bk', 'password': PW}).status_code, 400)
            self.assertEqual(client.post('/api/backups', json={}).status_code, 400)
        self.assertFalse(client.get('/api/backups').get_json()['external'])

    def test_a_percent_encoded_user_reaches_the_server_decoded(self):
        name = f'svc@corp{os.getpid()}'
        admin = self.db.connect()
        try:
            try:
                admin.execute(f'CREATE ROLE "{name}" LOGIN PASSWORD \'p/w@x\'')
            except Exception as exc:          # a test server whose user may not make roles
                self.skipTest(f'cannot create a role: {exc}')
            self.addCleanup(self._drop_role, name)
            admin.execute(f'GRANT pg_read_all_data TO "{name}"')
        finally:
            admin.close()
        from urllib.parse import quote, urlsplit
        u = urlsplit(self.db.url)
        url = f'postgresql://{quote(name, safe="")}:{quote("p/w@x", safe="")}@{u.hostname}:{u.port or 5432}{u.path}'
        made = backup.create(Database(url), 'essentials')
        self.assertGreater(made['bytes'], 1000)

    def _drop_role(self, name):
        conn = self.db.connect()
        try:
            conn.execute(f'DROP OWNED BY "{name}"')
            conn.execute(f'DROP ROLE IF EXISTS "{name}"')
        finally:
            conn.close()



@unittest.skipUnless(dbfactory.PG and PG_TOOLS, 'needs STORAGEFORGE_TEST_PG and pg_dump, pg_restore and psql')
class RealPgSite(PgSite):
    """Archive and reset of a PostgreSQL site."""

    def test_archive_writes_a_dump_that_restores_and_changes_nothing(self):
        self.backups.mkdir(exist_ok=True)
        (self.backups / 'storageforge-essentials-20260101-030000.dump').write_bytes(b'old backup')
        r = reset.archive(self.db, str(self.archive))
        out = Path(r['archive'])
        self.assertEqual((out / 'vault_secret').read_text(), OLD)
        self.assertTrue((out / 'backups' / 'storageforge-essentials-20260101-030000.dump').exists())
        self.assertIn('pg_restore', (out / 'README.txt').read_text())
        self.assertEqual(self.hosts(), ['nas'])
        self.assertEqual(self.secret_file.read_text(), OLD)
        dump = next((out / 'database').glob('storageforge-full-*.dump'))
        empty = dbfactory.make(self, self.tmp / 'from-archive.db', empty=True)
        self.assertEqual(backup.restore(empty, str(dump))['keys'], 1)
        self.assertEqual(self.sql('SELECT count(*) FROM mounts', db=empty)[0][0], 1)

    def test_reset_archives_the_old_site_and_starts_a_new_one_in_the_same_database(self):
        self.backups.mkdir(exist_ok=True)
        (self.backups / 'storageforge-pre-restore-20260101-030000.dump').write_bytes(b'older')
        sign_in = self.data / 'authelia'
        sign_in.mkdir()
        authelia.empty_users(sign_in)
        authelia.add_user(sign_in, 'old-admin', 'an old client password', ['admins'])
        r = reset.run(self.db, 'Client B', str(self.archive), True)
        new_secret = self.secret_file.read_text()
        self.assertNotEqual(new_secret, OLD)
        conn = self.db.connect()
        try:
            with vault.Vault(self.db, conn, new_secret.encode()).unlock() as v:
                self.assertEqual(v.list_keys(), [])
                self.assertEqual(v.key_policy(), 'generate-only')
                self.assertTrue(vault.AuditLog(self.db, conn, v.audit_key).verify()[0])
            self.assertEqual(site.name(conn), 'Client B')
            self.assertEqual(conn.scalar('SELECT count(*) FROM hosts'), 0)
            self.assertEqual(conn.scalar('SELECT count(*) FROM users'), 0)
        finally:
            conn.close()
        self.assertEqual(list(self.backups.iterdir()), [])
        out = Path(r['archive'])
        # nobody of the old client signs in to the new one: the first admin is added to the sign-in service
        self.assertIsNone(r['token'])
        self.assertEqual(authelia.list_users(sign_in), [])
        self.assertIn('old-admin', (out / 'sign-in' / 'users_database.yml').read_text())
        self.assertTrue((out / 'backups' / 'storageforge-pre-restore-20260101-030000.dump').exists())
        self.assertEqual(json.loads((out / 'left-behind.json').read_text())['keys_on_hosts'][0]['host'], 'nas-*')
        old = dbfactory.make(self, self.tmp / 'old.db', empty=True)
        backup.restore(old, str(next((out / 'database').glob('storageforge-full-*.dump'))))
        conn = old.connect()
        try:
            with vault.Vault(old, conn, OLD.encode()).unlock() as v:
                self.assertEqual([k['name'] for k in v.list_keys()], ['client-a-key'])
            self.assertEqual(conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'site.reset'"), 1)
            self.assertEqual(site.name(conn), 'Client A')
        finally:
            conn.close()

    def test_reset_refuses_while_a_server_runs(self):
        lock = reset.hold_server_lock(self.db)
        try:
            with self.assertRaisesRegex(SystemExit, 'server is running'):
                reset.run(self.db, 'Client B', str(self.archive), True)
        finally:
            lock.close()
        self.assertEqual(self.secret_file.read_text(), OLD)
        self.assertEqual(list(self.archive.iterdir()), [])
        self.assertEqual(self.hosts(), ['nas'])


if __name__ == '__main__':
    unittest.main()
