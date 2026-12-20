"""The Workloads page in a real browser: the tree of a fixture fleet (a Docker host with a stack, a libvirt host, a Proxmox VE node), folding, the
filter, the keyboard, an action from the panel through its check to a saved plan, typed confirmation of a destructive step, typing in a review that
keeps re-checking, the create wizard on a Proxmox node, and cloud-init templates: made, previewed and compared in their dialog, given a vault
secret by name for a password or a file, and chosen or made on the wizard's First boot page. Nothing is applied: the page only saves plans. Needs Playwright and its Chromium."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import tempfile
import threading
import time
import unittest

from storageforge_index import apiconn, pvenode, secretstore, security, server, users, vault
from storageforge_index.db import Database
from signin import sign_in_page

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
PW = 'a long enough password'
SECRET = 's' * 48
NODE = pvenode.parse_node([
    's\tlocal\tdir\tactive\t98497780\t12345678',
    's\tlocal-lvm\tlvmthin\tactive\t365768704\t0',
    't\tlocal\tiso,vztmpl,backup',
    't\tlocal-lvm\timages,rootdir',
    'i\tlocal:iso/debian-13.iso\t786432000',
    'v\tlocal:vztmpl/debian-13-standard_13.0-1_amd64.tar.zst\t126000000'])
XO_POOL = 'b7569d99-30f8-178a-7d94-801de3e29b5b'
DISK = {'target': 'vda', 'device': 'disk', 'bus': 'virtio', 'format': 'qcow2', 'source': '/var/lib/libvirt/images/x.qcow2'}


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserWorkloads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from werkzeug.serving import make_server
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = Database(f'sqlite:///{cls.tmp.name}/idx.db')
        conn = cls.db.connect()
        cls.db.migrate(conn)
        users.create(conn, 'admin', PW, 'admin')
        now = int(time.time())
        for name in ('dock', 'kvm', 'pve'):
            conn.execute(f"""INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json, last_scanned_at)
                             VALUES (:n, :n, 'scan', '{{}}', {cls.db.ts(':t')})""", {'n': name, 't': now})
        hid = conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'dock'")
        cs = [{'id': 'a', 'name': 'wiki-db-1', 'image': 'postgres:16', 'state': 'running', 'labels': {'com.docker.compose.project': 'wiki'}, 'mounts': []},
              {'id': 'b', 'name': 'wiki-web-1', 'image': 'nginx:1.27', 'state': 'running', 'labels': {'com.docker.compose.project': 'wiki'}, 'mounts': []}]
        conn.execute("INSERT INTO docker_hosts (host_id, engine, access, root_dir, containers_json, volumes_json, compose_json, scan_id, updated_at) "
                     "VALUES (:h, 'docker', 'direct', '/var/lib/docker', :c, '[]', '[]', NULL, :t)", {'h': hid, 'c': json.dumps(cs), 't': now})
        security._save_measurement(conn, 'kvm', 'infra', now, 'test', {'tools': ['virsh'], 'libvirt': [
            {'name': 'db-vm', 'state': 'running', 'vcpus': 2, 'memory_mib': 4096, 'disks': [DISK], 'nics': [], 'graphics': [], 'snapshots': []},
            {'name': 'test-vm', 'state': 'shut off', 'vcpus': 1, 'memory_mib': 1024, 'disks': [], 'nics': [], 'graphics': [], 'snapshots': []}],
            'podman_rootless': [{'user': 'ana', 'containers': [{'id': 'r', 'name': 'ana-app', 'image': 'nginx:1.27', 'state': 'running', 'labels': {}, 'mounts': []}]}]})
        security._save_measurement(conn, 'pve', 'infra', now, 'test', {'tools': ['qm', 'pct', 'lxc-ls', 'pvesm'], 'proxmox_node': NODE, 'proxmox': [
            {'kind': 'qemu', 'vmid': 101, 'name': 'web', 'state': 'running', 'memory_mib': 2048, 'cores': 2, 'disks': [], 'nics': []},
            {'kind': 'lxc', 'vmid': 200, 'name': 'dns', 'state': 'stopped', 'memory_mib': 512, 'cores': 1, 'disks': [], 'nics': [], 'unprivileged': True}],
            'lxc': [{'name': '200', 'state': 'stopped'}]})
        vault.Vault(cls.db, conn, SECRET.encode()).init()          # two step secrets, for a template that names them; their values stay here
        with vault.Vault(cls.db, conn, SECRET.encode()).unlock() as v:
            cls.values = [secretstore.make(v, conn, n, k, 24)[1] for n, k in (('web-admin-pw', 'password'), ('app-token', 'token'))]
            for name in ('xo-ro', 'xo-lab'):          # two Xen Orchestra connections: one only reads, one may make VMs (CT-09)
                row = apiconn.add(v, conn, 'xo', name, f'https://{name}.example', 'storageforge', 'x' * 43, 'admin')
                conn.execute("UPDATE platform_connections SET cert_sha256 = :c WHERE conn_id = :i", {'c': ':'.join(['AB'] * 32), 'i': row['conn_id']})
                if name == 'xo-lab':
                    apiconn.set_actions(conn, row['conn_id'], ['create-vm'])
                    conn.execute("INSERT INTO platform_objects (conn_id, kind, ref, data_json, read_at) VALUES (:i, 'xo-pool', :p, :d, :t)",
                                 {'i': row['conn_id'], 'p': XO_POOL, 'd': json.dumps({'id': XO_POOL, 'name': 'XO Lab'}), 't': now})
        conn.close()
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
        cls.tmp.cleanup()

    def setUp(self):
        self.page = self.browser.new_page(viewport={'width': 1400, 'height': 900})
        self.addCleanup(self.page.close)
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))      # the stack names the line when CI catches one
        sign_in_page(self.page, self.base, 'admin')
        self.page.wait_for_selector('.tabs button')
        self.page.goto(self.base + '/workloads')
        self.page.wait_for_selector('.wl-node')

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def node(self, id):
        return self.page.locator(f'.wl-node[data-id="{id}"]')

    def open_panel(self, id):
        self.node(id).click()
        self.page.wait_for_selector(f'.wl-node[data-id="{id}"][aria-selected="true"]')

    def act(self, label):
        self.page.click(f'#wl-panel button:text-is("{label}")')
        self.page.wait_for_selector('dialog.wlwiz[open]')

    def ready(self):
        self.page.wait_for_selector('.wlsave:not([disabled])', timeout=5000)

    def plans(self):
        return self.page.evaluate("""async () => {
            const list = (await (await fetch('/api/changes')).json()).plans;
            return Promise.all(list.map(async (p) => (await fetch('/api/changes/' + p.id)).json()));
        }""")

    def test_the_tree_folds_filters_and_moves_by_keyboard(self):
        hosts = self.page.locator('.wl-node.k-host')
        self.assertEqual(hosts.count(), 3)
        self.assertEqual(self.page.locator('.wl-node[data-id^="rt:pve:"]').count(), 1)       # one proxmox branch; the guests read as lxc too are not a second
        self.assertEqual(self.page.locator('.wl-node[data-id="rt:pve:proxmox"]').count(), 1)
        self.assertEqual(self.page.locator('.wl-node[data-id="wl:pve:proxmox:web"]').count(), 1)
        self.assertEqual(self.page.locator('.wl-node[data-id="wl:kvm:libvirt:db-vm"]').count(), 1)
        self.node('host:kvm').locator('[data-fold]').click()
        self.assertEqual(self.page.locator('.wl-node[data-id^="wl:kvm:"]').count(), 0)
        self.node('host:kvm').locator('[data-fold]').click()
        self.assertEqual(self.page.locator('.wl-node[data-id^="wl:kvm:"]').count(), 3)
        self.page.fill('#wl-q', 'db')
        self.assertTrue(self.node('wl:dock:docker:wiki-db-1').evaluate('n => !n.classList.contains("dim")'))
        self.assertTrue(self.node('wl:dock:docker:wiki-web-1').evaluate('n => n.classList.contains("dim")'))
        self.assertTrue(self.node('wl:pve:proxmox:web').evaluate('n => n.classList.contains("dim")'))
        self.assertTrue(self.node('wl:kvm:libvirt:db-vm').evaluate('n => !n.classList.contains("dim")'))
        self.page.fill('#wl-q', '')
        self.page.focus('.wl-node[data-id="fleet"]')
        for _ in range(4):                                  # fleet, dock, docker, the wiki stack, wiki-db-1
            self.page.keyboard.press('ArrowDown')
        self.assertEqual(self.page.evaluate('document.activeElement.dataset.id'), 'wl:dock:docker:wiki-db-1')
        self.page.keyboard.press('Enter')
        self.page.wait_for_selector('#wl-panel h2:text-is("wiki-db-1")')

    def test_stop_is_checked_and_saved_as_a_plan_and_again_without_a_clash(self):
        self.open_panel('wl:kvm:libvirt:db-vm')
        ids = []
        for _ in range(2):                                  # the same action twice in a row: the second name would clash, and retries
            self.act('Stop')
            self.ready()
            self.page.click('.wlsave')
            self.page.wait_for_selector('.wlopen')
            ids.append(self.page.locator('.wlopen').get_attribute('href'))
            self.page.click('dialog.wlwiz button:text-is("Close")')
        self.assertEqual(len(set(ids)), 2, ids)
        mine = [p for p in self.plans() if any(t['type'] == 'workload-action' for t in p['tasks'])]
        self.assertEqual(len(mine), 2, mine)
        self.assertTrue(all(len(p['tasks']) == 1 and p['tasks'][0]['params']['name'] == 'db-vm' for p in mine))
        self.assertEqual(len({p['name'] for p in mine}), 2)

    def test_typing_in_a_review_keeps_its_focus_while_the_check_reruns(self):
        for panel, button, field in (('wl:kvm:libvirt:db-vm', 'Snapshots…', 'Snapshot'), ('wl:pve:proxmox:web', 'Snapshot', 'Snapshot name (snapshot only)')):
            self.open_panel(panel)
            self.act(button)
            self.page.wait_for_selector('dialog.wlwiz input[aria-label="Plan name"]')
            box = self.page.locator(f'dialog.wlwiz label.field:has(> span:text-is("{field} (optional)")) input, dialog.wlwiz label.field:has(> span:text-is("{field}")) input').first
            box.click()
            self.page.keyboard.type('ab')
            self.page.wait_for_timeout(700)                 # longer than the 300 ms wait and the check
            self.page.keyboard.type('cd')
            self.assertEqual(box.input_value(), 'abcd')
            self.assertTrue(box.evaluate('n => n === document.activeElement'))
            name = self.page.locator('dialog.wlwiz input[aria-label="Plan name"]')
            name.click()
            self.page.keyboard.press('End')
            self.page.keyboard.type('xy')
            self.page.wait_for_timeout(700)
            self.page.keyboard.type('zw')
            self.assertTrue(name.input_value().endswith('xyzw'))
            self.assertTrue(name.evaluate('n => n === document.activeElement'))
            self.page.keyboard.press('Escape')
            self.page.wait_for_selector('dialog.wlwiz', state='detached')

    def test_a_destructive_action_needs_its_name_typed(self):
        self.open_panel('wl:pve:proxmox:dns')
        self.act('Remove…')
        self.assertIn('destructive', self.page.inner_text('dialog.wlwiz'))
        box = self.page.locator('dialog.wlwiz input[aria-label="Type its name again to confirm"]')
        self.assertTrue(self.page.locator('.wlsave').is_disabled())
        box.fill('dn')
        self.page.wait_for_timeout(600)
        self.assertTrue(self.page.locator('.wlsave').is_disabled())
        box.fill('dns')
        self.ready()
        self.assertTrue(self.page.locator('.wlsave').is_enabled())

    def test_a_failed_save_does_not_keep_save_disabled_after_the_name_changes(self):
        self.open_panel('wl:kvm:libvirt:db-vm')
        self.act('Stop')
        self.ready()
        self.page.route('**/api/changes', lambda r: r.fulfill(status=400, json={'error': 'refused for the test'}) if r.request.method == 'POST' else r.continue_())
        self.page.click('.wlsave')
        self.page.wait_for_selector('dialog.wlwiz .st-failed:has-text("refused for the test")')
        self.assertTrue(self.page.locator('.wlsave').is_disabled())
        self.page.unroute('**/api/changes')
        self.page.locator('dialog.wlwiz input[aria-label="Plan name"]').fill('another name')
        self.ready()

    def test_edit_engine_settings_asks_for_the_fields_and_saves_one_docker_daemon_task(self):
        self.open_panel('rt:dock:docker')
        self.act('Edit engine settings…')
        field = self.page.locator('dialog.wlwiz label.field:has(> span:text-matches("^Log size per file")) input').first
        self.page.wait_for_selector('dialog.wlwiz label.field')
        self.assertTrue(self.page.locator('.wlsave').is_disabled())       # nothing is set yet: at least one setting is needed
        self.assertEqual(self.page.locator('dialog.wlwiz .lv-crit').count(), 0)         # and that is asked plainly, not shown as a failed check
        self.assertEqual(self.page.locator('dialog.wlwiz .st-failed').count(), 0)
        self.assertIn('at least one setting', self.page.inner_text('dialog.wlwiz'))
        field.fill('10m')
        self.ready()
        self.page.click('.wlsave')
        self.page.wait_for_selector('.wlopen')
        mine = [p for p in self.plans() if any(t['type'] == 'docker-daemon' for t in p['tasks'])]
        self.assertEqual(len(mine), 1, mine)
        self.assertEqual([(t['type'], t['host'], t['params']['log_max_size']) for t in mine[0]['tasks']], [('docker-daemon', 'dock', '10m')])
        self.page.click('dialog.wlwiz button:text-is("Close")')

    def test_the_wizard_on_a_proxmox_node_makes_a_container_plan(self):
        self.open_panel('host:pve')
        self.page.click('#wl-panel button:text-is("+ New")')
        self.page.wait_for_selector('dialog.wlwiz .wlwiz-kind')
        self.assertEqual(sorted(self.page.locator('dialog.wlwiz .wlwiz-kind').evaluate_all('xs => xs.map(x => x.dataset.kind)')), ['pve-ct', 'pve-vm'])
        self.page.click('.wlwiz-kind[data-kind="pve-ct"] input')
        self.page.click('dialog.wlwiz button:text-is("Next")')
        field = lambda label, tag: self.page.locator(f'dialog.wlwiz label.field:has(> span:text-is("{label}")) {tag}').first
        field('Hostname', 'input').fill('web-02')
        template = field('Template (storage:vztmpl/file, or a name to download)', 'select')
        self.assertEqual(template.evaluate('n => n.tagName'), 'SELECT')
        self.assertIn('Another template…', template.evaluate('n => [...n.options].map(o => o.text)'))
        template.select_option(index=1)
        typed = self.page.locator('dialog.wlwiz label.field:has(> span:text-is("Template (storage:vztmpl/file, or a name to download)")) input')
        self.assertTrue(typed.is_hidden())
        template.select_option(label='Another template…')
        self.assertTrue(typed.is_visible())
        typed.fill('alpine-3.22-default_20250617_amd64.tar.xz')
        storage = field('Storage for the root disk', 'select')
        self.assertEqual(storage.evaluate('n => [...n.options].map(o => o.value)'), ['', 'local-lvm'])      # only the storage that holds containers' disks
        storage.select_option('local-lvm')
        for _ in range(6):
            if self.page.locator('.wlsave').count():
                break
            self.page.click('dialog.wlwiz button:text-is("Next")')
        self.ready()
        self.page.click('.wlsave')
        self.page.wait_for_selector('.wlopen')
        made = [p for p in self.plans() if any(t['type'] == 'pve-ct' for t in p['tasks'])]
        self.assertEqual(len(made), 1)
        self.assertEqual(made[0]['tasks'][0]['params']['hostname'], 'web-02')
        self.assertEqual(made[0]['tasks'][0]['params']['template'], 'alpine-3.22-default_20250617_amd64.tar.xz')

    def test_a_node_offers_to_create_its_own_guests_and_containers_but_no_generic_lxc(self):
        self.open_panel('host:pve')
        buttons = self.page.locator('#wl-panel .wl-actions button').all_inner_texts()
        self.assertIn('+ New proxmox', buttons)
        self.assertNotIn('+ New lxc', buttons)
        got = self.page.evaluate("""async () => {
            const t = await wwTypes(), kinds = (h) => wwKinds(t, h, '').map((k) => `${k.runtime}:${k.kind}`).sort();
            return { node: kinds({ proxmox: true, runtimes: ['proxmox', 'lxc', 'libvirt', 'incus'] }),
                     docker: kinds({ proxmox: true, runtimes: ['proxmox', 'lxc', 'docker'] }),
                     buttons: wlNewRuntimes({ proxmox: true, runtimes: ['proxmox', 'lxc', 'libvirt', 'docker', 'podman', 'incus'] }),
                     plain: wlNewRuntimes({ runtimes: ['lxc', 'libvirt'] }) };
        }""")
        self.assertEqual(got['node'], ['proxmox:pve-ct', 'proxmox:pve-vm'])
        self.assertEqual(got['docker'], ['docker:container', 'docker:stack', 'proxmox:pve-ct', 'proxmox:pve-vm'])
        self.assertEqual(got['buttons'], ['proxmox', 'docker', 'podman'])
        self.assertEqual(got['plain'], ['lxc', 'libvirt'])

    def test_a_xen_orchestra_connection_offers_a_vm_only_when_its_action_list_allows_it(self):
        self.open_panel('conn:xo-ro')
        new = self.page.locator('#wl-panel button:text-is("+ New VM")')
        self.assertTrue(new.is_disabled())
        self.assertIn('This connection only reads. To make VMs here, allow "create VMs" on Connections > xo-ro', self.page.locator('#wl-maker-why').inner_text())
        self.open_panel('conn:xo-lab')
        self.act('+ New VM')
        self.assertEqual(self.page.locator('dialog.wlwiz .wlwiz-kind').evaluate_all('xs => xs.map(x => x.dataset.kind)'), ['xo-vm'])
        self.page.click('dialog.wlwiz button:text-is("Next")')
        field = lambda label, tag: self.page.locator(f'dialog.wlwiz label.field:has(> span:text-is("{label}")) {tag}').first
        field('VM name, and its host name', 'input').fill('web-01')
        pool = field('Pool (its UUID)', 'select')
        self.assertIn('XO Lab', pool.evaluate('n => [...n.options].map(o => o.text)'))
        pool.select_option(XO_POOL)
        field('VM template (its UUID, in that pool)', 'input').fill('f03cd1b0-6f0b-4e22-a3b4-5a8a3f1b2c3d')
        for _ in range(6):
            if self.page.locator('.wlsave').count():
                break
            self.page.click('dialog.wlwiz button:text-is("Next")')
        self.ready()
        self.assertIn('runs in the controller', self.page.locator('dialog.wlwiz').inner_text())
        self.page.click('.wlsave')
        self.page.wait_for_selector('.wlopen')
        made = [p for p in self.plans() if any(t['type'] == 'xo-vm' for t in p['tasks'])]
        self.assertEqual(len(made), 1)
        self.assertEqual((made[0]['tasks'][0]['host'], made[0]['tasks'][0]['params']['pool']), ('api:xo-lab', XO_POOL))

    def test_a_rootless_podman_container_offers_no_actions_and_says_who_manages_it(self):
        self.open_panel('wl:kvm:podman:ana-app')
        self.assertEqual(self.page.locator('#wl-panel .wl-actions button').count(), 0)
        self.assertIn('managed by its user (ana)', self.page.inner_text('#wl-panel'))
        self.open_panel('wl:kvm:libvirt:db-vm')
        self.assertGreater(self.page.locator('#wl-panel .wl-actions button').count(), 0)

    def test_the_proxmox_vm_page_puts_the_source_with_its_iso_or_image(self):
        self.open_panel('host:pve')
        self.page.click('#wl-panel button:text-is("+ New")')
        self.page.wait_for_selector('dialog.wlwiz .wlwiz-kind')
        self.page.click('.wlwiz-kind[data-kind="pve-vm"] input')
        self.page.click('dialog.wlwiz button:text-is("Next")')
        shown = lambda: self.page.locator('dialog.wlwiz label.field:visible > span').all_inner_texts()
        first = shown()
        self.assertEqual(first[:3], ['Name', 'Install from', 'Cloud image (image only) (optional)'], first)
        self.assertFalse(any(t.startswith('ISO image') for t in first))
        self.page.locator('dialog.wlwiz label.field:has(> span:text-is("Install from")) select').select_option('iso')
        after = shown()
        self.assertEqual(after[:3], ['Name', 'Install from', 'ISO image on the node (iso only) (optional)'], after)
        self.assertFalse(any(t.startswith('Cloud image') for t in after))


    # ── cloud-init templates (CT-11): the toolbar's dialog makes, previews and compares a template, the wizard's First boot page of a
    # vm-create step chooses it, and Make a template from this VM copies what the step says beyond its login
    D = 'dialog.ciwiz'

    def wizard(self, host, kind):
        self.open_panel(f'host:{host}')
        self.page.click('#wl-panel button:text-is("+ New")')
        self.page.wait_for_selector('dialog.wlwiz .wlwiz-kind')
        self.page.click(f'.wlwiz-kind[data-kind="{kind}"] input')
        self.page.click('dialog.wlwiz button:text-is("Next")')
        return self.page.locator('dialog.wlwiz .wlwiz-steps li').all_inner_texts()

    def to_page(self, title):
        for _ in range(8):
            if self.page.inner_text('dialog.wlwiz h2') == title:
                return
            self.page.click('dialog.wlwiz button:text-is("Next")')
        self.fail(f'no page {title}')

    def field(self, scope, label):
        return self.page.locator(f'{scope} label.field:has(> span:text-is("{label}")) input').first

    def checked(self):
        """The step the review sends to the check, and the check's lines."""
        with self.page.expect_request(lambda r: r.url.endswith('/api/changes/check') and r.method == 'POST') as req:
            self.to_page('Review')
        self.page.wait_for_selector('dialog.wlwiz .wl-check li')
        return json.loads(req.value.post_data)['tasks'][0], self.page.locator('dialog.wlwiz .wl-check li').all_inner_texts()

    def test_the_first_boot_page_is_on_vm_create_and_not_on_the_steps_without_a_template(self):
        self.assertIn('First boot', self.wizard('kvm', 'vm-create'))
        self.page.keyboard.press('Escape')
        self.page.wait_for_selector('dialog.wlwiz', state='detached')
        self.assertNotIn('First boot', self.wizard('kvm', 'vm-iso'))
        self.page.keyboard.press('Escape')
        self.page.wait_for_selector('dialog.wlwiz', state='detached')
        self.assertIn('First boot', self.wizard('pve', 'pve-vm'), 'a Proxmox VM from a cloud image takes a template (CT-06)')
        self.page.locator('dialog.wlwiz label.field:has(> span:text-is("Install from")) select').select_option('iso')
        self.page.click('dialog.wlwiz button:text-is("Back")')         # the steps are drawn again with the page
        self.page.click('dialog.wlwiz button:text-is("Next")')
        self.assertNotIn('First boot', self.page.locator('dialog.wlwiz .wlwiz-steps li').all_inner_texts(), 'nor one from an ISO')

    def test_a_template_is_made_previewed_compared_and_chosen_for_a_vm(self):
        D = self.D
        self.page.click('#wl-ci')
        self.page.wait_for_selector(f'{D} .ci-row')
        self.assertEqual(self.page.locator(f'{D} .ci-row').first.get_attribute('data-name'), 'login-only')
        self.page.click(f'{D} button:text-is("+ New template")')
        self.page.fill(f'{D} input[aria-label="Template name"]', 'web-base')
        self.page.click(f'{D} details[data-sec="Packages"] > summary')
        self.field(f'{D} details[data-sec="Packages"]', 'Packages').fill('nginx chrony')
        self.page.wait_for_function("""() => document.querySelector('dialog.ciwiz .ci-pre').textContent.includes('"chrony"')""")
        pre = self.page.inner_text(f'{D} .ci-pre')
        self.assertIn('<a password nobody knows, made on the host>', pre)
        self.assertNotIn('@@SF:', pre)
        self.page.click(f'{D} .cisave')
        self.page.wait_for_selector(f'{D} h2:text-is("Cloud-init template web-base")')
        self.page.click(f'{D} details[data-sec="Time and language"] > summary')
        self.field(D, 'Time zone').fill('UTC')
        self.page.click(f'{D} button:text-is("Save as v2")')
        self.page.wait_for_selector(f'{D} button:text-is("Save as v3")')
        self.page.click(f'{D} .ci-cmp > summary')
        self.page.click(f'{D} .ci-cmp button:text-is("Compare")')
        self.page.wait_for_selector(f'{D} .ci-compare li')
        self.assertEqual(self.page.locator(f'{D} .ci-compare li').all_inner_texts(), ["Time zone is the image's own in v1 and UTC in v2."])
        self.page.click(f'{D} button:text-is("Back to the list")')
        row = self.page.locator(f'{D} .ci-row[data-name="web-base"]')
        row.wait_for()
        self.assertIn('nginx, chrony · UTC', row.inner_text())
        self.assertIn('libvirt ✓', row.inner_text())
        self.page.keyboard.press('Escape')
        self.page.wait_for_selector(D, state='detached')
        # the wizard: the template on the First boot page, its newest version, and the preview with this step's values
        self.wizard('kvm', 'vm-create')
        self.field('dialog.wlwiz', 'VM name, and its host name').fill('web-01')
        self.to_page('First boot')
        self.page.select_option('dialog.wlwiz select[aria-label="Template"]', 'web-base')
        self.page.wait_for_selector('dialog.wlwiz select[aria-label="Version"] option:text-is("v2 (newest)")', state='attached')
        self.page.click('dialog.wlwiz .ci-stepprev > summary')
        self.page.wait_for_function("""() => document.querySelector('dialog.wlwiz .ci-pre').textContent.includes('"UTC"')""")
        pre = self.page.inner_text('dialog.wlwiz .ci-pre')
        self.assertIn('"hostname": "web-01"', pre)
        self.assertNotIn('@@SF:', pre)
        step, lines = self.checked()
        self.assertEqual(step['params']['cloudinit'], 'web-base')         # the newest: the save pins it
        self.assertTrue(any(x.startswith('first boot from web-base v2') for x in lines), lines)

    def test_a_password_and_a_file_take_a_vault_secret_by_name_and_the_preview_shows_only_the_name(self):
        D = self.D
        self.page.click('#wl-ci')
        self.page.wait_for_selector(f'{D} .ci-row')
        self.page.click(f'{D} button:text-is("+ New template")')
        self.page.fill(f'{D} input[aria-label="Template name"]', 'with-secrets')
        self.page.click(f'{D} details[data-sec="Users"] > summary')
        self.page.click(f'{D} details[data-sec="Users"] button:text-is("+ User")')
        card = f'{D} .ci-card[data-user]'
        self.field(card, 'Name').fill('deploy')
        pw = self.page.locator(f'{card} select[aria-label="Password"]')
        pw.locator('option[value="web-admin-pw"]').wait_for(state='attached')          # the vault's names, filled in once they are read
        self.assertEqual(pw.locator('option').all_inner_texts(), ['None', 'app-token', 'web-admin-pw'])
        pw.select_option('web-admin-pw')
        self.page.check(f'{card} input[type=radio][value="password"]')
        self.page.click(f'{D} details[data-sec="Files"] > summary')
        self.page.click(f'{D} details[data-sec="Files"] button:text-is("+ File")')
        f = f'{D} details[data-sec="Files"] .ci-card'
        self.field(f, 'Path').fill('/etc/app/token')
        self.page.check(f'{f} input[type=radio][value="secret"]')
        self.page.locator(f'{f} select[aria-label="Contents from the vault"]').select_option('app-token')
        self.assertEqual(self.page.locator(f'{f} textarea').count(), 0, 'a secret file has no text box')
        self.page.wait_for_function("""() => document.querySelector('dialog.ciwiz .ci-pre').textContent.includes('vault secret app-token')""")
        pre = self.page.inner_text(f'{D} .ci-pre')
        self.assertIn('<vault secret web-admin-pw, hashed at deploy>', pre)
        self.assertIn('<vault secret app-token>', pre)
        self.assertNotIn('@@SF:', pre)
        self.assertEqual(self.page.locator(f'{D} input[type=password]').count(), 0, 'no box takes a value')
        self.page.click(f'{D} .cisave')
        self.page.wait_for_selector(f'{D} h2:text-is("Cloud-init template with-secrets")')
        saved = self.page.evaluate("async () => (await (await fetch('/api/cloudinit/templates/with-secrets')).json()).template")
        self.assertEqual(saved['users'][0]['password_secret'], 'web-admin-pw')
        self.assertEqual(saved['users'][0]['sudo'], 'password')
        self.assertEqual((saved['write_files'][0]['content_secret'], saved['write_files'][0]['content']), ('app-token', ''))
        self.assertEqual(self.page.input_value(f'{D} .ci-card[data-user] select[aria-label="Password"]'), 'web-admin-pw', 'the saved template opens with its names')
        html = self.page.content()
        for value in self.values:
            self.assertNotIn(value, html)

    def test_make_a_template_from_this_vm_copies_the_guest_agent_and_no_address(self):
        self.wizard('kvm', 'vm-create')
        self.field('dialog.wlwiz', 'VM name, and its host name').fill('web-02')
        self.to_page('Settings')
        self.page.click('dialog.wlwiz details > summary')                   # the optional settings, folded
        self.page.check('dialog.wlwiz label.check:has-text("Install the guest agent") input')
        self.page.click('dialog.wlwiz button:text-is("Back")')
        self.page.wait_for_selector('dialog.wlwiz h2:text-is("First boot")')
        self.page.click('dialog.wlwiz button:text-is("Make a template from this VM…")')
        D = 'dialog.ciwiz'
        self.page.wait_for_selector(f'{D} details[data-sec="Packages"]')
        self.assertEqual(self.page.input_value(f'{D} input[aria-label="Template name"]'), 'web-02-base')
        self.assertIn('The login account stays in each VM step', self.page.inner_text(D))
        self.assertEqual(self.page.inner_text(f'{D} details[data-sec="Packages"] .ci-sum'), 'qemu-guest-agent · update first')
        self.assertIn('1 command at first boot', self.page.inner_text(f'{D} details[data-sec="Commands"] .ci-sum'))
        self.assertEqual(self.page.inner_text(f'{D} details[data-sec="Network"] .ci-sum'), 'left to the image')
        self.assertTrue(self.page.inner_text(f'{D} details[data-sec="Parameters"] .ci-sum').startswith('none'))
        self.page.click(f'{D} button:text-is("Save as v1")')
        self.page.wait_for_selector(D, state='detached')
        self.page.wait_for_selector('dialog.wlwiz select[aria-label="Version"] option:text-is("v1 (newest)")', state='attached')
        self.assertEqual(self.page.input_value('dialog.wlwiz select[aria-label="Template"]'), 'web-02-base')
        step, _ = self.checked()
        self.assertEqual(step['params']['cloudinit'], 'web-02-base@1')
        self.assertIs(step['params']['guest_agent'], True)
