"""Cloud-init templates on the Workloads page (design 2026-11-26-cloud-init-templates, CT-11): the JSON the page reads. The list's one
line and the systems a template fits, Make a template from this VM (POST /api/cloudinit/from-step, a read that saves nothing), and the
page's own files. The page itself is driven in test_browser_workloads. Runs on PostgreSQL too when STORAGEFORGE_TEST_PG is set."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import tempfile
import unittest
from pathlib import Path

import dbfactory

from storageforge_index import cloudinit as ci
from storageforge_index import cloudinit_store as store
from storageforge_index import server, users
from signin import sign_in

PW = 'a long enough password'
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtleWtleWtleWtleQ me@laptop'


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = dbfactory.make(self, Path(self.tmp.name) / 'idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)


class Summary(unittest.TestCase):
    def test_what_a_template_does_in_one_line(self):
        body, _ = ci.check({'users': [{'name': 'deploy'}, {'name': 'ops'}, {'name': 'web'}], 'packages': ['nginx', 'chrony'],
                            'write_files': [{'path': f'/etc/f{i}', 'content': 'x'} for i in range(3)],
                            'network': {'mode': 'static', 'interfaces': [{'match': 'en*', 'addresses': ['10.0.4.21/24']}]},
                            'power_state': {'mode': 'poweroff'}})
        self.assertEqual(store.summary(body), '3 users · nginx, chrony · 3 files · fixed address · power off when done')

    def test_long_lists_are_cut_and_an_empty_template_says_so(self):
        body, _ = ci.check({'packages': ['a1', 'b2', 'c3', 'd4', 'e5'], 'runcmd': [['true']], 'network': {'mode': 'dhcp'},
                            'timezone': 'UTC', 'swap': {'size': '2G'}, 'extra': 'snap:\n  commands: []\n'})
        self.assertEqual(store.summary(body), 'a1, b2, c3 and 2 more · 1 command · swap 2G · DHCP · UTC · extra cloud-config')
        self.assertEqual(store.summary(ci.check({})[0]), 'nothing beyond the login account')

    def test_the_systems_a_template_fits(self):
        self.assertEqual(store.fits(ci.check({})[0]), [{'system': 'libvirt', 'step': 'vm-create', 'ok': True, 'reason': ''}, {'system': 'Incus', 'step': 'incus', 'ok': True, 'reason': ''},
                                                 {'system': 'Proxmox VE', 'step': 'pve-vm', 'ok': True, 'reason': ''}, {'system': 'OS install', 'step': 'os-install', 'ok': True, 'reason': ''},
                                                 {'system': 'Xen Orchestra', 'step': 'xo-vm', 'ok': True, 'reason': ''},
                                                 {'system': 'TrueNAS', 'step': 'truenas-seed', 'ok': True, 'reason': ''}])


class FromStep(unittest.TestCase):
    def test_vm_create_copies_the_guest_agent_and_not_the_login(self):
        r = store.from_step('vm-create', {'name': 'web-01', 'user': 'gabe', 'ssh_key': KEY, 'sudo': 'nopasswd', 'guest_agent': True})
        self.assertEqual(r['name'], 'web-01-base')
        t = r['template']
        self.assertEqual(t['packages'], ['qemu-guest-agent'])
        self.assertEqual(t['runcmd'], [['sh', '-c', ci.AGENT_START]])
        self.assertNotIn('users', t)
        self.assertNotIn(KEY, json.dumps(r))
        self.assertEqual(ci.check(t)[0]['packages'], ['qemu-guest-agent'], 'what it gives saves as it is')
        # the renderer merges the step's own guest agent with the template's: one package and one start command
        body, _ = ci.check(t)
        doc = ci.render(body, {'name': 'web-01', 'ssh_key': KEY, 'guest_agent': True, 'values': {}}, 'vm-create').files['user-data'].decode()
        self.assertEqual(doc.count('"qemu-guest-agent"'), 1)
        self.assertEqual(doc.count('rc-update add qemu-guest-agent'), 1)

    def test_no_guest_agent_gives_an_empty_template(self):
        r = store.from_step('vm-create', {'name': 'db', 'guest_agent': False})
        self.assertEqual(r['template'], {'note': 'made from the vm-create step db'})
        self.assertEqual(store.from_step('vm-create', {'name': 'db', 'guest_agent': 'false'})['template'].get('packages'), None)

    def test_pve_vm_and_os_install_networks(self):
        self.assertEqual(store.from_step('pve-vm', {'name': 'web'})['template']['network'], {'mode': 'dhcp'})
        self.assertEqual(store.from_step('os-install', {'name': 'n', 'network': 'dhcp'})['template']['network'], {'mode': 'dhcp'})
        for net in ('same', 'fixed', ''):
            self.assertNotIn('network', store.from_step('os-install', {'name': 'n', 'network': net})['template'])

    def test_no_address_parameter_is_ever_made(self):
        for kind, p in (('vm-create', {'name': 'a', 'guest_agent': True}), ('pve-vm', {'name': 'a', 'ip': '10.0.0.5/24'}),
                        ('os-install', {'name': 'a', 'network': 'fixed'})):
            self.assertNotIn('params', store.from_step(kind, p)['template'], kind)

    def test_the_name_fits_the_name_rule(self):
        self.assertEqual(store.from_step('vm-create', {'name': 'x' * 70})['name'], 'x' * 59 + '-base')
        self.assertEqual(store.from_step('vm-create', {})['name'], 'new-vm-base')
        self.assertTrue(store.NAME.fullmatch(store.from_step('vm-create', {'name': '-odd name'})['name']))

    def test_other_steps_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'vm-iso'):
            store.from_step('vm-iso', {'name': 'a'})


class Listing(Base):
    def test_each_template_has_its_line_and_its_systems(self):
        store.save(self.conn, 'web-base', {'packages': ['nginx']}, 'root')
        rows = store.listing(self.conn)
        self.assertEqual(rows[0]['name'], 'login-only')
        self.assertEqual(rows[0]['summary'], 'the login account each VM step names, and nothing else')
        self.assertEqual(rows[1]['summary'], 'nginx')
        self.assertEqual(rows[1]['fits'], [{'system': 'libvirt', 'step': 'vm-create', 'ok': True, 'reason': ''}, {'system': 'Incus', 'step': 'incus', 'ok': True, 'reason': ''},
                                                 {'system': 'Proxmox VE', 'step': 'pve-vm', 'ok': True, 'reason': ''}, {'system': 'OS install', 'step': 'os-install', 'ok': True, 'reason': ''},
                                                 {'system': 'Xen Orchestra', 'step': 'xo-vm', 'ok': True, 'reason': ''},
                                                 {'system': 'TrueNAS', 'step': 'truenas-seed', 'ok': True, 'reason': ''}])


class Api(Base):
    def setUp(self):
        super().setUp()
        users.create(self.conn, 'root', PW, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def login(self, name, role=None):
        if role:
            users.create(self.conn, name, PW, role)
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def test_from_step_is_a_read_a_viewer_may_make(self):
        viewer = self.login('val', 'viewer')
        r = viewer.post('/api/cloudinit/from-step', json={'type': 'vm-create', 'host': 'kvm', 'params': {'name': 'web-01', 'guest_agent': True}})
        self.assertEqual(r.status_code, 200, r.json)
        self.assertEqual(r.json['name'], 'web-01-base')
        self.assertEqual(r.json['template']['packages'], ['qemu-guest-agent'])
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM cloudinit_templates'), 0, 'it saves nothing')
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action LIKE 'cloudinit%'"), 0)

    def test_from_step_refusals(self):
        root = self.login('root')
        self.assertEqual(root.post('/api/cloudinit/from-step', json={'type': 'vm-iso', 'params': {}}).status_code, 400)
        self.assertEqual(root.post('/api/cloudinit/from-step', json={'type': 'vm-create', 'params': 'x'}).status_code, 400)

    def test_the_list_carries_the_line_and_the_systems(self):
        root = self.login('root')
        self.assertEqual(root.put('/api/cloudinit/templates/web', json={'template': {'packages': ['nginx']}}).status_code, 200)
        rows = root.get('/api/cloudinit/templates').json['templates']
        self.assertEqual([(t['name'], t['summary']) for t in rows], [('login-only', 'the login account each VM step names, and nothing else'), ('web', 'nginx')])

    def test_the_page_loads_the_template_dialog(self):
        c = self.login('root')
        body = c.get('/workloads').data.decode()
        self.assertIn('id="wl-ci"', body)
        self.assertLess(body.index('/workloadwiz.js'), body.index('/cloudinitwiz.js'))
        self.assertEqual(c.get('/cloudinitwiz.js').status_code, 200)

    def test_the_preview_never_writes_template_text_as_html(self):
        js = (Path(server.__file__).parent / 'static' / 'cloudinitwiz.js').read_text()
        self.assertNotIn('innerHTML', js)
        self.assertNotIn('insertAdjacentHTML', js)

    def test_a_secret_is_chosen_by_its_vault_name_and_no_box_takes_a_value(self):
        js = (Path(server.__file__).parent / 'static' / 'cloudinitwiz.js').read_text()
        self.assertIn("'/api/keys/secrets'", js, 'the names come from the secret store\'s listing, which gives no value')
        self.assertIn('password_secret', js)
        self.assertIn('content_secret', js)
        self.assertNotIn("type: 'password'", js)


if __name__ == '__main__':
    unittest.main()
