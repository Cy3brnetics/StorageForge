"""The Moves page's backup step in a real browser (design 2026-11-27-backup-tools-design, BK-04, and the Jobs page's run job, BK-09): the tool, the repository as three cards
with Borg's storage service greyed and its reason, the live retention sentence, the key released at each run with its warning in full, the
check's Toolbox offer as a button that stages the install, and the plan saved. Needs playwright and its chromium."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import tempfile
import threading
import unittest
import uuid

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

from storageforge_index import moves, readings, server, users
from storageforge_index.db import Database
from signin import sign_in_page

PW = 'correct horse battery staple'


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserMoves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from werkzeug.serving import make_server
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = Database(f'sqlite:///{cls.tmp.name}/idx.db')
        cls.conn = cls.db.connect()
        cls.db.migrate(cls.conn)
        users.create(cls.conn, 'admin', PW, 'admin')
        for name, addr in (('nas01', '10.0.0.5'), ('backup01', '10.0.0.6')):
            cls.conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, ssh_port, ip_address, created_at, last_scanned_at, inventory_json)
                                 VALUES (:n, :a, 'root', 22, :a, {cls.db.ts(':t')}, {cls.db.ts(':t')}, '{{}}')""", {'n': name, 'a': addr, 't': 1700000000})
            cls.conn.execute("""INSERT INTO mounts (host_id, mount_point, source, filesystem_type, total_bytes, used_bytes, scan_state, mount_options)
                                SELECT host_id, '/', '/dev/sda1', 'ext4', 1000000000000, 1000000000, 'skipped', 'rw' FROM hosts WHERE hostname = :n""", {'n': name})
        readings.save(cls.conn, 'nas01', 'infra', 1700000000, 'test', {'toolbox': {'c': {'versions': {'borg': 'borg 1.2.8'}, 'units': {}, 'restore_tests': [], 'seal': None}}})
        cls.conn.execute("""INSERT INTO device_credentials (cred_uuid, name, username, dek_nonce, wrapped_dek, nonce, ciphertext, created_at)
                            VALUES (:u, 'RESTIC-PHOTOS', 'secret', :b, :b, :b, :b, 1700000000)""", {'u': str(uuid.uuid4()), 'b': b'x'})
        cls.http = make_server('127.0.0.1', 0, server.create_app(server.App(cls.db), 's' * 48), threaded=True)
        threading.Thread(target=cls.http.serve_forever, daemon=True).start()
        cls.base = f'http://127.0.0.1:{cls.http.server_port}'
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        cls.http.shutdown()
        cls.conn.close()
        cls.tmp.cleanup()

    def setUp(self):
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(30000)
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))
        self.page.on('console', lambda m: self.errors.append(m.text) if 'Content Security Policy' in m.text else None)
        sign_in_page(self.page, self.base, 'admin')
        self.page.wait_for_url(self.base + '/**')
        self.page.wait_for_selector('.tabs button')
        self.page.wait_for_selector('html[data-route-ready]', state='attached')

    def test_a_backup_step_is_made_checked_offered_its_tool_and_saved(self):
        page = self.page
        page.click('.tabs button[data-tab="moves"]')
        page.wait_for_selector('#movesbox button:has-text("+ Add step")')
        page.fill('#movesbox input[aria-label="Plan name"]', 'Photos backup')
        page.press('#movesbox input[aria-label="Plan name"]', 'Tab')
        page.click('#movesbox button:has-text("+ Add step")')
        page.select_option('.mvstep select[aria-label="Method"]', 'backup')
        page.wait_for_selector('.bkstep')
        page.select_option('.mvstep .mvend select', 'nas01')                       # the folder backed up
        page.fill('.mvstep .mvend input[aria-label="Back up path"]', '/srv/photos')
        page.press('.mvstep .mvend input[aria-label="Back up path"]', 'Tab')
        self.assertEqual(page.locator('.bkkind').count(), 3)
        self.assertEqual(page.get_attribute('.bkkind[data-kind="local"]', 'aria-checked'), 'true')
        self.assertIn('nas01', page.inner_text('.bkstep .mvend'), 'a repository of this host is on the source host, not chosen again')
        # Borg cannot reach a storage service: the card says why and cannot be chosen
        page.select_option('.bkstep select[aria-label="Backup tool"]', 'borg')
        page.wait_for_selector('.bkkind[data-kind="backend"][disabled]')
        self.assertIn('Borg reaches a folder or another host over SSH only', page.inner_text('.bkkind[data-kind="backend"]'))
        page.select_option('.bkstep select[aria-label="Backup tool"]', 'restic')
        page.wait_for_selector('.bkkind[data-kind="backend"]:not([disabled])')
        page.fill('.bkstep input[aria-label="Repository folder path"]', '/mnt/backup/photos')
        page.press('.bkstep input[aria-label="Repository folder path"]', 'Tab')
        page.select_option('.bkstep select[aria-label="Repository key"]', 'RESTIC-PHOTOS')
        # retention is deleting, said as the numbers change
        page.fill('.bkstep input[aria-label="daily snapshots to keep"]', '9')
        page.press('.bkstep input[aria-label="daily snapshots to keep"]', 'Tab')
        page.wait_for_selector('.bksentence:has-text("9 daily")')
        self.assertIn('9 daily', page.inner_text('.bksentence'))
        # the key released at each run: the warning in full
        page.check('.bkstep input[type=radio][value="run"]')
        page.wait_for_selector('.bkrun.st-running')
        self.assertIn('backups stop while the controller is down or its vault is locked', page.inner_text('.bkrun'))
        self.assertIn('the repository key never stays on nas01', page.inner_text('.bkrun'))
        self.assertIn('a five-field cron expression such as 30 2 * * *', page.inner_text('.bkrunwhen'))      # BK-09: what its schedule may be
        page.check('.bkstep input[type=radio][value="file"]')
        # the check offers restic from the Toolbox; the button stages it (answered here, as the Toolbox's own tests cover the staging)
        staged = []

        def stage(route):
            staged.append(json.loads(route.request.post_data))
            route.fulfill(status=201, content_type='application/json', body=json.dumps({'plan_id': 41, 'host': 'nas01'}))
        page.route('**/api/toolbox/stage', stage)
        page.click('#movesbox button:has-text("Check")')
        page.wait_for_selector('.mvcheck li.lv-crit:has-text("restic is not installed on nas01: install it from the Toolbox")')
        self.assertIn('retention is deleting', page.inner_text('.mvcheck'))
        page.click('.mvcheck button.mvfix')
        page.wait_for_selector('#mvmsg:has-text("saved as the change plan #41")')
        self.assertEqual(staged, [{'host': 'nas01', 'tool': 'restic'}])
        page.click('#mvsave')
        page.wait_for_selector('#mvmsg:has-text("Saved.")')
        pid = page.evaluate('MV.plan.id')
        s = moves.get_plan(self.conn, pid)['steps'][0]
        self.assertEqual((s['method'], s['options']['tool'], s['options']['repo_kind'], s['options']['key_secret'], s['dst']),
                         ('backup', 'restic', 'local', 'RESTIC-PHOTOS', {'host': 'nas01', 'path': '/mnt/backup/photos'}))
        self.assertEqual(s['options']['keep']['daily'], 9)
        self.assertEqual(self.errors, [])

    def test_a_job_whose_key_is_released_at_each_run_says_so_on_the_jobs_page(self):
        """BK-09: the row carries a badge, and says in full that backups stop while StorageForge is down."""
        spec = {'id': 'p9-s1', 'src': '/srv/photos', 'pre': [], 'post': [], 'routes': [], 'backup': {'tool': 'restic', 'key_mode': 'run'}}
        self.conn.execute("""INSERT INTO jobs (job_id, plan_id, step_id, name, method, runner_host, source_host, schedule, spec_json, token_hash,
                                               paused, deployed_at)
                             VALUES ('p9-s1', 9, 's1', 'backup nas01:/srv/photos -> restic nas01:/mnt/backup/photos', 'backup', 'nas01', 'nas01',
                                     '30 2 * * *', :s, 'x', 0, 1700000000)""", {'s': json.dumps(spec)})
        self.addCleanup(self.conn.execute, "DELETE FROM jobs WHERE job_id = 'p9-s1'")
        page = self.page
        page.click('.tabs button[data-tab="deploy"]')
        page.click('#deploy-subnav button[data-sub="jobs"]')
        row = page.locator('.dpjob:has-text("p9-s1"), .dpjob:has-text("/srv/photos")').first
        row.wait_for(state='visible')
        self.assertIn('runs only while the controller is up', row.inner_text())
        self.assertIn('backups stop while the controller is down or its vault is locked', row.inner_text())
        self.assertEqual(self.errors, [])

    def test_a_backup_jobs_snapshots_browse_and_check_on_the_jobs_page(self):
        """BK-10: the job's menu lists its snapshots by the tool's short id, a snapshot opens as a folder, and the check is its own action."""
        spec = {'id': 'p8-s1', 'src': '/srv/photos', 'pre': [], 'post': [], 'routes': [], 'backup': {'tool': 'restic', 'key_mode': 'file', 'src': '/srv/photos'}}
        self.conn.execute("""INSERT INTO jobs (job_id, plan_id, step_id, name, method, runner_host, source_host, schedule, spec_json, token_hash,
                                               paused, deployed_at)
                             VALUES ('p8-s1', 8, 's1', 'backup nas01:/srv/photos -> restic nas01:/mnt/backup/photos', 'backup', 'nas01', 'nas01',
                                     'daily', :s, 'y', 0, 1700000000)""", {'s': json.dumps(spec)})
        self.addCleanup(self.conn.execute, "DELETE FROM jobs WHERE job_id = 'p8-s1'")
        snap = '3f2a9c1e' + '0' * 56
        asked = []

        def answer(body):
            def fulfill(route):
                asked.append(route.request.url.rsplit('/', 1)[-1])
                route.fulfill(status=200, content_type='application/json', body=json.dumps(body))
            return fulfill
        page = self.page
        page.route(re.compile(r'/api/(~[0-9a-f]{8}/)?deploy/jobs/p8-s1/snapshots$'), answer({'status': 'ok', 'output': '', 'snapshots': [
            {'id': snap, 'name': snap, 'label': snap[:8], 'time': 1790910000, 'size': 2048}]}))
        page.route(re.compile(r'/api/(~[0-9a-f]{8}/)?deploy/jobs/p8-s1/browse$'), answer({'job': 'p8-s1', 'snapshot': snap, 'path': '', 'error': None,
                                                              'entries': [{'type': 'd', 'size': 0, 'mtime': 0, 'name': 'june'}]}))
        page.route(re.compile(r'/api/(~[0-9a-f]{8}/)?deploy/jobs/p8-s1/check$'), answer({'status': 'ok', 'output': 'started the repository check'}))
        page.click('.tabs button[data-tab="deploy"]')
        page.click('#deploy-subnav button[data-sub="jobs"]')
        row = page.locator('.dpjob:has-text("/srv/photos -> restic")').first
        row.wait_for(state='visible')
        row.locator('button:has-text("⋯")').click()
        page.locator('.ctxmenu').wait_for(state='visible')
        self.assertIn('Check the repository now', page.inner_text('.ctxmenu'))
        page.click('.ctxmenu >> text=Snapshots…')
        page.wait_for_selector('#dpjobpanel button:has-text("3f2a9c1e")')
        page.click('#dpjobpanel button:has-text("3f2a9c1e")')
        page.wait_for_selector('#dpjobpanel button:has-text("june/")')
        row.locator('button:has-text("⋯")').click()
        page.click('.ctxmenu >> text=Check the repository now')
        page.wait_for_timeout(300)
        self.assertEqual(asked, ['snapshots', 'browse', 'check'])
        self.assertEqual(self.errors, [])


if __name__ == '__main__':
    unittest.main()
