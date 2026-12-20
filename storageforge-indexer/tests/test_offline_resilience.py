"""Offline resilience & controller-restart catch-up verification (Rule 16).

Verifies that when StorageForge is completely shut off:
  1. Deployed jobs (mirror, archive) keep running locally on hosts, fail fast on the dead REPORT_URL
     without hanging or double-retrying, and persist state.json and runs.jsonl locally.
  2. Shares (NFS exports, SMB shares, client fstab mounts) hold zero runtime dependency on StorageForge
     and continue operating/reporting cleanly on hosts while StorageForge is down.
  3. VMs (vm-create/libvirt definitions, autostart, vm_snapshot and vm_backup tasks) and workloads
     (Docker/Podman compose stacks) hold zero runtime dependency on StorageForge and continue running
     and recording task runs locally while StorageForge is down.
  4. Schedules (schedscript.py) execute on schedule while StorageForge is down, fail fast on the dead
     REPORT_URL, and record runs locally in /var/lib/storageforge/scheduler/<id>/runs.jsonl.
  5. When StorageForge comes back up (close_interrupted + jobs.catchup(db, startup=True)), it
     automatically picks up:
       - job runs that completed while StorageForge was shut off,
       - live byte progress / active state for jobs still running across the outage,
       - cleared stale pre-shutdown job_state rows for jobs whose service finished while SF was off,
       - task runs, schedule runs, and deploy_runs that completed on hosts during the outage,
     via BOTH signed root deploy probes AND unprivileged scan-only SSH catch-up.
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import getpass
import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from werkzeug.serving import make_server
from signin import sign_in

try:
    import dbfactory
except ImportError:
    from tests import dbfactory

from storageforge_index import (
    alerts,
    changes,
    confirm,
    deploy,
    jobs,
    jobscript,
    moves,
    scheduler,
    schedscript,
    server,
    shares,
    steps_vm,
    steps_workloads,
    tasks,
    users,
    vault,
)
from storageforge_index.remote import known_hosts_name

SECRET = b'offline-resilience-vault-secret-at-least-32-bytes'
ADMIN_PW = 'a very strong offline test password'


class LiveHttpController:
    """Real HTTP server running StorageForge's Flask app on 127.0.0.1:<port> that can be shut off and restarted."""

    def __init__(self, db, port: int = 0):
        self.db = db
        self.core = server.App(db)
        self.app = server.create_app(self.core, 's' * 48)
        self.srv = make_server('127.0.0.1', port, self.app, threaded=True)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f'http://127.0.0.1:{self.port}'

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=5)


class OfflineAutonomyAndReconnectTests(unittest.TestCase):
    def setUp(self):
        jobs.forget_catchup()
        short_base = '/tmp' if os.path.isdir('/tmp') and os.access('/tmp', os.W_OK) else None
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-off-', dir=short_base))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data_dir = self.tmp / 'sfdata'
        self.runtime_dir = self.tmp / 'sfrun'
        self.data_dir.mkdir()
        self.runtime_dir.mkdir(mode=0o700)

        env_patch = mock.patch.dict(os.environ, {
            'STORAGEFORGE_VAULT_SECRET': SECRET.decode(),
            'STORAGEFORGE_DATA_DIR': str(self.data_dir),
            'STORAGEFORGE_RUNTIME_DIR': str(self.runtime_dir),
        })
        env_patch.start()
        self.addCleanup(env_patch.stop)

        self.db = dbfactory.make(self, self.tmp / 'sf.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        vault.Vault(self.db, self.conn, SECRET).init()
        users.create(self.conn, 'admin', ADMIN_PW, 'admin')

        # Host layout in tempdir for unprivileged storageforge-job / schedscript / tasks execution
        self.etc = self.tmp / 'host/etc'
        self.var = self.tmp / 'host/var'
        (self.etc / 'jobs').mkdir(parents=True)
        (self.etc / 'serve').mkdir(parents=True)
        (self.etc / 'scheduler').mkdir(parents=True)
        (self.var / 'run').mkdir(parents=True)
        (self.var / 'tasks').mkdir(parents=True)
        self.jbin = self.tmp / 'storageforge-job'
        self.jbin.write_text(jobscript.JOB_SCRIPT.replace('export LC_ALL=C PATH=', 'export LC_ALL=C PATH="$PATH":'))
        self.jbin.chmod(0o755)

        self.conn.execute(
            "INSERT INTO hosts (hostname, ssh_host, ssh_port, ssh_user, inventory_json) "
            "VALUES ('rock01', '127.0.0.1', 22, 'scan', :inv)",
            {'inv': json.dumps({'packages': 'pm apt-get\ninit systemd\nhave bash\nhave sudo\nhave rsync\nhave zstd\n'})},
        )
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'rock01'")
        self.conn.execute(
            "INSERT INTO mounts (host_id, mount_point, source, filesystem_type, total_bytes, used_bytes, scan_state, mount_options) "
            "VALUES (:h, '/', '/dev/sda1', 'ext4', :t, :u, 'indexed', 'rw')",
            {'h': hid, 't': 500 * (1024 ** 3), 'u': 50 * (1024 ** 3)},
        )

    def _deploy_local_job(self, plan_id: int, step_id: str, method: str, src: Path, dst: Path, report_url: str, token: str) -> str:
        plan = {
            'id': plan_id,
            'name': f'Plan {plan_id}',
            'steps': [{
                'id': step_id,
                'method': method,
                'src': {'host': 'rock01', 'path': str(src)},
                'dst': {'host': 'rock01', 'path': str(dst)},
                'options': {'archive_codec': 'zstd-high'} if method == 'archive' else {},
            }],
        }
        sp = jobs.specs(self.conn, plan)[0]
        jid = sp['id']
        now = int(time.time())
        self.conn.execute('DELETE FROM jobs WHERE job_id = :id', {'id': jid})
        self.conn.execute(
            """INSERT INTO jobs (job_id, plan_id, step_id, name, method, runner_host, source_host, schedule,
                                 spec_json, token_hash, paused, deployed_at)
               VALUES (:id, :p, :st, :n, :m, 'rock01', 'rock01', :sch, :spec, :tok, 0, :t)""",
            {
                'id': jid, 'p': plan_id, 'st': sp['step'], 'n': sp['name'], 'm': sp['method'],
                'sch': sp['schedule'], 'spec': json.dumps({**sp, 'reports': bool(report_url)}),
                'tok': jobs.token_hash(token), 't': now - 3600,
            },
        )
        (self.etc / 'jobs' / f'{jid}.conf').write_text(jobs.conf_text(sp, report_url).replace('/usr/local/sbin/storageforge-job', str(self.jbin)))
        (self.etc / 'jobs' / f'{jid}.token').write_text(token + '\n')
        (self.etc / 'jobs' / f'{jid}.token').chmod(0o600)
        (self.etc / 'serve' / f'{jid}.conf').write_text(jobs.serve_text(sp))
        return jid

    def _run_job_cli(self, *args) -> subprocess.CompletedProcess:
        env = {
            **os.environ,
            'STORAGEFORGE_JOB_ETC': str(self.etc),
            'STORAGEFORGE_JOB_VAR': str(self.var),
        }
        return subprocess.run([str(self.jbin), *args], env=env, capture_output=True, text=True, timeout=30)

    def test_jobs_shares_vms_schedules_work_while_sf_is_shut_off_and_catch_up_on_restart(self):
        # 1. Start a REAL StorageForge HTTP server and verify online reporting works first
        sf1 = LiveHttpController(self.db).start()
        dead_port = sf1.port
        report_url = sf1.url
        alerts.set_setting(self.conn, 'report_url', report_url, 'admin')

        src_mirror = self.tmp / 'src_mirror'
        dst_mirror = self.tmp / 'dst_mirror'
        src_arc = self.tmp / 'src_arc'
        dst_arc = self.tmp / 'dst_arc/music.tar.zst'
        src_mirror.mkdir()
        src_arc.mkdir()
        (src_mirror / 'track01.flac').write_bytes(b'FLAC-ONLINE-' * 500)
        (src_arc / 'album.wav').write_bytes(b'WAV-DATA-' * 2000)

        jid_mirror = self._deploy_local_job(1, 'mirror', 'mirror', src_mirror, dst_mirror, report_url, 'tok-mirror-123')
        jid_arc = self._deploy_local_job(2, 'music', 'archive', src_arc, dst_arc, report_url, 'tok-arc-456')
        jid_live = self._deploy_local_job(3, 'bigarc', 'archive', src_arc, self.tmp / 'dst_live/big.tar.zst', report_url, 'tok-live-789')

        # Run mirror while StorageForge is ONLINE -> reports straight over HTTP!
        r_online = self._run_job_cli('run', jid_mirror)
        self.assertEqual(r_online.returncode, 0, r_online.stdout + r_online.stderr)
        self.assertEqual((dst_mirror / 'track01.flac').read_bytes(), (src_mirror / 'track01.flac').read_bytes())
        ov_online = {j['id']: j for j in jobs.overview(self.conn)}
        self.assertEqual(ov_online[jid_mirror]['state'], 'ok')
        self.assertTrue(ov_online[jid_mirror]['last']['via'].startswith('report:'))

        # Seed a deploy_run & job_state that were "in flight" right before StorageForge lost power / shut off
        in_flight_nonce = 'deadbeefcafebabe0011223344556677'
        deploy_run_id = self.conn.scalar(
            """INSERT INTO deploy_runs (group_id, host, kind, ref, mode, status, script_sha, actor, started_at, nonce, output)
               VALUES ('g1', 'rock01', 'changes', '1', 'apply', 'running', 'sha', 'web:admin', :t, :n, 'applying VM & share steps...\n')
               RETURNING run_id""",
            {'t': int(time.time()) - 30, 'n': in_flight_nonce},
        )
        jobs.ingest_state(self.conn, {
            'job': jid_arc, 'run': 'aaaaaaaa-1234-1234-1234-123456789012',
            'state': 'starting', 'started_at': int(time.time()) - 25, 'at': int(time.time()) - 25,
        })

        # ── 2. SHUT OFF STORAGEFORGE COMPLETELY ──
        sf1.stop()
        with socket.socket() as probe_sock:
            self.assertNotEqual(probe_sock.connect_ex(('127.0.0.1', dead_port)), 0, 'StorageForge HTTP port must be closed')

        # ── 3A. Verify JOBS keep working while StorageForge is SHUT OFF (and fail fast on dead REPORT_URL) ──
        (src_mirror / 'track02_while_sf_off.flac').write_bytes(b'OFFLINE-SYNC-' * 800)
        t0 = time.monotonic()
        r_off_mirror = self._run_job_cli('run', jid_mirror)
        elapsed_mirror = time.monotonic() - t0
        self.assertEqual(r_off_mirror.returncode, 0, r_off_mirror.stdout + r_off_mirror.stderr)
        self.assertLess(elapsed_mirror, 8.0, 'Offline REPORT_URL must fail fast without double-timeout stalling')
        self.assertEqual((dst_mirror / 'track02_while_sf_off.flac').read_bytes(), (src_mirror / 'track02_while_sf_off.flac').read_bytes())
        self.assertIn('could not report to', r_off_mirror.stderr)

        r_off_arc = self._run_job_cli('run', jid_arc)
        self.assertEqual(r_off_arc.returncode, 0, r_off_arc.stdout + r_off_arc.stderr)
        final_arc = Path(json.loads(self.conn.scalar('SELECT spec_json FROM jobs WHERE job_id = :j', {'j': jid_arc}))['dst'])
        self.assertTrue(final_arc.is_file())
        self.assertTrue(Path(f'{final_arc}.sha256').is_file())
        # Verify lossless archive integrity even while StorageForge is gone
        r_ver = self._run_job_cli('verify', jid_arc)
        self.assertEqual(r_ver.returncode, 0, r_ver.stdout + r_ver.stderr)

        # Simulate jid_live currently mid-run on rock01 when StorageForge comes back (writing .sf-part + state.json)
        live_dst = Path(json.loads(self.conn.scalar('SELECT spec_json FROM jobs WHERE job_id = :j', {'j': jid_live}))['dst'])
        live_dst.parent.mkdir(parents=True, exist_ok=True)
        Path(f'{live_dst}.sf-part.5555').write_bytes(b'Z' * (8 * 1024 * 1024))
        (self.var / 'jobs' / jid_live).mkdir(parents=True, exist_ok=True)
        (self.var / 'jobs' / jid_live / 'state.json').write_text(json.dumps({
            'event': 'sync', 'job': jid_live, 'run': 'bbbbbbbb-1234-1234-1234-123456789012',
            'state': 'archiving', 'percent': None, 'speed': '64.0 MB/s', 'bytes': 4 * 1024 * 1024,
            'total_bytes': None, 'started_at': int(time.time()) - 120,
            'detail': 'compressing (zstd-high on receiver rock01)', 'dedup_ratio': 0, 'route': '', 'node': '',
            'at': int(time.time()) - 95,
        }) + '\n')

        # ── 3B. Verify SHARES remain self-contained and operational with StorageForge OFF ──
        shares.save_export(self.db, self.conn, 'rock01', {
            'protocol': 'NFS', 'path': '/srv/media', 'clients': '10.0.0.0/24', 'options': 'ro,sync,no_subtree_check', 'mounts': [],
        }, None, 'admin')
        shares.save_export(self.db, self.conn, 'rock01', {
            'protocol': 'SMB', 'name': 'docs', 'path': '/srv/docs', 'clients': '', 'smb': {'guest': True, 'browseable': True}, 'mounts': [],
        }, None, 'admin')
        share_sh = shares.script(self.conn, 'rock01')
        self.assertEqual(subprocess.run(['bash', '-n'], input=share_sh, text=True, capture_output=True).returncode, 0)
        self.assertNotIn(report_url, share_sh, 'Generated share script must have zero runtime dependency on StorageForge URL')
        self.assertIn('/etc/exports.d/storageforge.exports', share_sh)
        self.assertIn('/etc/samba/storageforge.conf', share_sh)

        # ── 3C. Verify VMs, Compose Stacks & VM Backup Tasks run locally while StorageForge is OFF ──
        # 1) VM creation & stack scripts parse cleanly and carry zero callbacks to StorageForge
        vm_plan = changes.normalize({
            'name': 'Provision hypervisor guests',
            'tasks': [
                {'type': 'vm-create', 'host': 'rock01', 'params': {
                    'name': 'app-vm-01', 'image': 'debian13', 'vcpus': '2', 'ram_mb': '2048', 'disk_gb': '20',
                    'user': 'admin', 'ssh_key': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@local',
                    'autostart': True, 'guest_agent': True,
                }},
                {'type': 'stack', 'host': 'rock01', 'params': {
                    'name': 'vaultwarden', 'runtime': 'docker', 'dir': '/opt/stacks/vaultwarden',
                    'compose': 'services:\n  app:\n    image: vaultwarden/server:1.32.0\n    restart: unless-stopped\n',
                }},
            ],
        })
        vm_sh = changes.script(self.conn, vm_plan)
        self.assertEqual(subprocess.run(['bash', '-n'], input=vm_sh, text=True, capture_output=True).returncode, 0)
        self.assertNotIn(report_url, vm_sh)
        self.assertIn('autostart', vm_sh)
        self.assertIn('restart: unless-stopped', vm_sh)

        # 2) Execute a real VM snapshot + VM backup storage task while StorageForge is OFF!
        stub_bin = self.tmp / 'stub_bin'
        stub_bin.mkdir()
        stub_log = self.tmp / 'virsh_calls.log'
        stub_log.write_text('')
        (stub_bin / 'virsh').write_text(
            '#!/bin/bash\n'
            'echo "virsh $*" >>"$STUB_LOG"\n'
            '[[ $1 == -c ]] && shift 2\n'
            'case $1 in\n'
            '  list) echo "app-vm-01" ;;\n'
            '  dominfo) [[ $2 == app-vm-01 ]] ;;\n'
            '  domstate) echo "running" ;;\n'
            '  qemu-agent-command) [[ $2 == app-vm-01 ]] ;;\n'
            '  snapshot-create-as) echo "$3" >>"$STUB_SNAPS" ;;\n'
            '  snapshot-list) cat "$STUB_SNAPS" 2>/dev/null ;;\n'
            '  domblklist) printf " Type Device Target Source\\n---\\n file disk vda /vms/app-vm-01.qcow2\\n" ;;\n'
            '  dumpxml) echo "<domain><name>app-vm-01</name></domain>" ;;\n'
            '  blockcommit) ;;\n'
            'esac\n'
        )
        (stub_bin / 'qemu-img').write_text('#!/bin/bash\necho "qemu-img $*" >>"$STUB_LOG"\nprintf "QCOW2-BACKUP" >"${@: -1}"\n')
        (stub_bin / 'logger').write_text('#!/bin/bash\nexit 0\n')
        for b in stub_bin.iterdir():
            b.chmod(0o755)

        vm_bk_dir = self.tmp / 'vm_backups'
        task_id = tasks.save_task(self.conn, {
            'name': 'nightly-vm-backup',
            'host': 'rock01',
            'blocks': [
                tasks._b('vm_snapshot', vms='app-vm-01', prefix='hourly', keep=3, quiesce='auto'),
                tasks._b('vm_backup', vms='app-vm-01', into=str(vm_bk_dir), keep=2, quiesce='auto'),
            ],
        }, 'admin')
        deploy.mark_deployed(self.conn, 'rock01', 'tasks', str(task_id), 'hash1', {}, 'web:admin')
        task_script = (tasks.script(self.conn, tasks.get_task(self.conn, task_id))
                       .replace('PATH=/usr/local/sbin', f'PATH={stub_bin}:/usr/local/sbin'))
        task_file = self.tmp / 'nightly-vm-backup.sh'
        task_file.write_text(task_script)
        task_file.chmod(0o755)
        r_task = subprocess.run(
            ['bash', str(task_file), '--run'],
            env={**os.environ, 'STUB_LOG': str(stub_log), 'STUB_SNAPS': str(self.tmp / 'vm_snaps'),
                 'STORAGEFORGE_TASK_STATE': str(self.var / 'tasks')},
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r_task.returncode, 0, r_task.stdout + r_task.stderr)
        self.assertTrue(any((vm_bk_dir / 'app-vm-01').glob('*/vda.qcow2')), 'VM backup disk must be written while SF is shut off')
        self.assertTrue((self.var / 'tasks' / 'runs.jsonl').is_file())

        # ── 3D. Verify SCHEDULES run locally while StorageForge is OFF and fail fast on dead REPORT_URL ──
        sched, _sched_tok = scheduler.create_schedule(self.conn, {
            'name': 'offline-maint',
            'host': 'rock01',
            'cron_expr': '0 * * * *',
            'task_type': 'task',
            'task_ref': str(task_id),
        }, 'admin')
        sid = sched['schedule_id']
        sched_root = self.tmp / 'sched_root'
        (sched_root / 'etc/scheduler').mkdir(parents=True)
        (sched_root / 'var').mkdir(parents=True)
        (sched_root / 'run').mkdir(parents=True)
        (sched_root / 'etc/scheduler' / f'{sid}.token').write_text('sched-tok\n')
        simple_task_sh = self.tmp / 'sched_inner.sh'
        simple_task_sh.write_text('#!/bin/bash\necho "scheduled task ran with SF off"\n')
        simple_task_sh.chmod(0o755)
        runner_txt = schedscript.runner_script(
            sched, [], scheduler.parse_cron('0 * * * *'), report_url, {}, str(simple_task_sh),
        )
        sched_sh = self.tmp / f'sched-{sid}.sh'
        sched_sh.write_text(runner_txt)
        sched_sh.chmod(0o755)
        r_sched = subprocess.run(
            ['bash', str(sched_sh), '--run'],
            env={**os.environ, 'STORAGEFORGE_SCHED_ROOT': str(sched_root)},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(r_sched.returncode, 0, r_sched.stdout + r_sched.stderr)
        self.assertIn('could not report to', r_sched.stderr)
        # Copy scheduler runs.jsonl into host VAR/scheduler/<sid>/runs.jsonl where host layout keeps it
        (self.var / 'scheduler' / str(sid)).mkdir(parents=True, exist_ok=True)
        shutil.copy(sched_root / 'var' / 'runs.jsonl', self.var / 'scheduler' / str(sid) / 'runs.jsonl')

        # Also record that the in-flight deploy_run finished cleanly on the host while SF was off!
        (self.var / 'run' / 'runs.jsonl').write_text(json.dumps({
            'nonce': in_flight_nonce, 'rc': 0, 'started': int(time.time()) - 30, 'finished': int(time.time()) - 5,
        }) + '\n')

        # Confirm that BEFORE StorageForge comes back up, the DB does NOT yet have the offline runs:
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM job_runs WHERE job_id = :j', {'j': jid_arc}), 0)
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM job_runs WHERE job_id = :j', {'j': jid_mirror}), 1)  # only the online run!
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM task_runs'), 0)
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM schedule_runs'), 0)

        # ── 4. BRING STORAGEFORGE BACK UP AND VERIFY AUTOMATIC CATCH-UP! ──
        # Step 4a: server.close_interrupted runs during App startup, marking the cut-off deploy_run interrupted
        server.close_interrupted(self.db, scans=True)
        self.assertEqual(self.conn.scalar('SELECT status FROM deploy_runs WHERE run_id = :r', {'r': deploy_run_id}), 'failed')

        # Step 4b: deploy.ready is enabled on rock01; run jobs.catchup(self.db, startup=True) executing catchup_script in real bash!
        deploy.set_access(self.conn, 'rock01', 'ready', '', 'admin')

        def local_signed_run(_db, host, script, *_a, **_k):
            # Stub systemctl so jid_live reports 'active' (PID 5555) while jid_mirror and jid_arc report 'inactive'
            fake_sys = self.tmp / 'fake_sys'
            fake_sys.mkdir(exist_ok=True)
            (fake_sys / 'systemctl').write_text(
                f'#!/bin/bash\n'
                f'if [[ "$*" == *"is-active sf-job-{jid_live}.service"* ]]; then echo active; exit 0; fi\n'
                f'if [[ "$*" == *"is-active"* ]]; then echo inactive; exit 3; fi\n'
                f'if [[ "$*" == *"-p MainPID"* && "$*" == *"{jid_live}"* ]]; then echo 5555; exit 0; fi\n'
                f'if [[ "$*" == *"-p SubState"* && "$*" == *"{jid_live}"* ]]; then echo running; exit 0; fi\n'
                f'exit 0\n'
            )
            (fake_sys / 'systemctl').chmod(0o755)
            env = {
                **os.environ,
                'PATH': f'{fake_sys}:{os.environ["PATH"]}',
                'STORAGEFORGE_JOB_ETC': str(self.etc),
                'STORAGEFORGE_JOB_VAR': str(self.var),
            }
            p = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=30)
            return {'status': 'ok' if p.returncode == 0 else 'failed', 'exit_code': p.returncode, 'output': p.stdout}

        sf2 = LiveHttpController(self.db).start()
        self.addCleanup(sf2.stop)
        with mock.patch.object(deploy, 'run', side_effect=local_signed_run):
            recovered = jobs.catchup(self.db, startup=True)

        self.assertGreaterEqual(recovered, 5, f'Expected mirror + archive + verify + task + schedule + deploy confirmation, got {recovered}')

        # Verify via the restarted StorageForge HTTP API (/api/deploy/jobs) that EVERY status caught up!
        client = sf2.app.test_client()
        self.assertEqual(sign_in(client, 'admin').status_code, 200)
        got_jobs = {j['id']: j for j in client.get('/api/deploy/jobs').get_json()['jobs']}

        # 1) Offline mirror run was picked up (now 2 total runs, latest via='status', state='ok')
        self.assertEqual(got_jobs[jid_mirror]['state'], 'ok')
        self.assertEqual(got_jobs[jid_mirror]['last']['via'], 'status')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM job_runs WHERE job_id = :j', {'j': jid_mirror}), 2)

        # 2) Offline archive run + offline verify run were BOTH picked up, and the pre-shutdown 'starting' row was cleared!
        self.assertEqual(got_jobs[jid_arc]['state'], 'ok')
        self.assertIsNone(got_jobs[jid_arc]['live'])
        self.assertIsNotNone(got_jobs[jid_arc]['last'])
        self.assertIsNotNone(got_jobs[jid_arc]['verify'])
        self.assertEqual(got_jobs[jid_arc]['verify']['rc'], 0)

        # 3) Currently-running archive job (jid_live) picked up live 'archiving' state AND 8 MiB .sf-part byte progress!
        self.assertIsNotNone(got_jobs[jid_live]['live'])
        self.assertEqual(got_jobs[jid_live]['live']['state'], 'archiving')
        self.assertEqual(got_jobs[jid_live]['live']['bytes'], 8 * 1024 * 1024)
        self.assertIn('compressing', got_jobs[jid_live]['live']['detail'])

        # 4) VM backup/snapshot storage task run while SF was off is now in task_runs!
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM task_runs WHERE host = :h AND exit_code = 0', {'h': 'rock01'}), 1)

        # 5) Schedule run while SF was off is now in schedule_runs!
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM schedule_runs WHERE schedule_id = :s AND exit_code = 0', {'s': sid}), 1)

        # 6) In-flight deploy_run interrupted by SF shutdown was confirmed ok from host runs.jsonl!
        dep_row = self.conn.one('SELECT status, host_state, host_exit, confirmed_at FROM deploy_runs WHERE run_id = :r', {'r': deploy_run_id})
        self.assertEqual((dep_row['status'], dep_row['host_state'], dep_row['host_exit']), ('ok', 'finished', 0))
        self.assertIsNotNone(dep_row['confirmed_at'])

    def test_scan_only_ssh_catchup_over_real_sshd_when_deploy_access_is_not_configured(self):
        """Even without root deploy access, StorageForge catches up over real SSH using the scan key when it comes back up."""
        sshd_bin = shutil.which('sshd') or '/usr/sbin/sshd'
        if not os.path.exists(sshd_bin):
            self.skipTest('sshd binary not available')

        ssh_dir = self.tmp / 'sshd'
        ssh_dir.mkdir()
        hostkey = ssh_dir / 'ssh_host_ed25519_key'
        clientkey = ssh_dir / 'scan_id_ed25519'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(hostkey)], check=True)
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(clientkey)], check=True)

        auth_keys = ssh_dir / 'authorized_keys'
        # Pass STORAGEFORGE_JOB_VAR via environment= or command wrapper so unprivileged sshd reads our tempdir host state
        pub = Path(f'{clientkey}.pub').read_text().strip()
        auth_keys.write_text(f'command="STORAGEFORGE_JOB_VAR={self.var} /bin/sh -c \\"$SSH_ORIGINAL_COMMAND\\"" {pub}\n')
        auth_keys.chmod(0o600)

        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]

        sshd_conf = ssh_dir / 'sshd_config'
        sshd_conf.write_text(
            f'Port {port}\nListenAddress 127.0.0.1\nHostKey {hostkey}\nAuthorizedKeysFile {auth_keys}\n'
            f'PidFile none\nUsePAM no\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel ERROR\n'
        )
        proc = subprocess.Popen([sshd_bin, '-D', '-e', '-f', str(sshd_conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(('127.0.0.1', port)) == 0:
                    break
            time.sleep(0.05)
        else:
            self.skipTest('unprivileged sshd did not start')

        self.conn.execute("UPDATE hosts SET ssh_host = '127.0.0.1', ssh_port = :p WHERE hostname = 'rock01'", {'p': port})
        host_pub = Path(f'{hostkey}.pub').read_text().strip()
        kh = self.data_dir / 'ssh' / 'known_hosts'
        kh.parent.mkdir(parents=True, exist_ok=True)
        kh.write_text(f'{known_hosts_name("127.0.0.1", port)} {host_pub}\n')
        kh.chmod(0o600)

        with vault.Vault(self.db, self.conn, SECRET).unlock() as v:
            v.add_key('scan-key', clientkey.read_bytes())
            v.bind('scan-key', '127.0.0.1', getpass.getuser(), port=port, actions='scan')

        # Deploy job WITHOUT deploy.set_access('ready'), run it while SF is "down", then call jobs.catchup(startup=True)
        src = self.tmp / 'scan_src'
        dst = self.tmp / 'scan_dst/data.tar.zst'
        src.mkdir()
        (src / 'doc.txt').write_text('important offline archive content\n' * 100)
        jid = self._deploy_local_job(9, 'cold', 'archive', src, dst, 'http://127.0.0.1:9', 'tok-999')
        jobs.ingest_state(self.conn, {'job': jid, 'run': 'cccccccc-1234-1234-1234-123456789012', 'state': 'starting', 'at': int(time.time()) - 300})

        r = self._run_job_cli('run', jid)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        jobs.forget_catchup()
        recovered = jobs.catchup(self.db, startup=True)
        self.assertEqual(recovered, 1)
        ov = {j['id']: j for j in jobs.overview(self.conn)}
        self.assertEqual(ov[jid]['state'], 'ok')
        self.assertIsNone(ov[jid]['live'])
        self.assertEqual(ov[jid]['last']['via'], 'scan')
        self.assertGreater(ov[jid]['last']['bytes'], 0)


if __name__ == '__main__':
    unittest.main()
