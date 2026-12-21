"""Workload exports (wlexport.py): a change plan's workload steps as Terraform or OpenTofu and as Puppet, read back and compared with the
plan they came from (the round trip), and checked by tofu, terraform and puppet where they are installed (here they are not, and those
checks skip). The readers below take the subset of HCL and of the Puppet language the exports write, and refuse anything else."""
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
from signin import sign_in

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import changes, wlexport

COMPOSE = 'services:\n  web:\n    image: docker.io/library/nginx:1.27\n    ports: ["127.0.0.1:8080:80"]\n    volumes: ["/srv/wiki:/usr/share/nginx/html:ro"]\n' \
          '    command: ["sh", "-c", "echo \'it\\\\s\' ${HOME}"]\n'
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop'
PLAN = {'name': 'web tier', 'tasks': [
    {'type': 'container', 'host': 'nas', 'params': {'runtime': 'docker', 'name': 'proxy', 'image': 'caddy:2', 'publish': '127.0.0.1:8443:443/tcp,80:80', 'binds': '/srv/caddy:/data:ro', 'restart': 'always'}},
    {'type': 'stack', 'host': 'nas', 'params': {'runtime': 'docker', 'name': 'wiki', 'compose': COMPOSE, 'labels': 'team=web', 'allow_from': '10.0.0.0/8'}},
    {'type': 'incus', 'host': 'nas', 'params': {'name': 'c1', 'image': 'images:debian/13', 'cpus': '2', 'memory_mb': '1024', 'publish': '8080:80', 'labels': 'team=web', 'pool': 'fast'}},
    {'type': 'vm-create', 'host': 'kvm', 'params': {'name': 'web-01', 'image': 'debian13', 'ssh_key': KEY, 'disk_gb': '30', 'ram_mb': '4096'}},
    {'type': 'vm-iso', 'host': 'kvm', 'params': {'name': 'pve', 'iso': 'custom', 'iso_url': 'https://x.example/pve.iso', 'iso_sha': 'a' * 64, 'bridge': 'br0'}},
    {'type': 'dir', 'host': 'nas', 'params': {'path': '/srv/wiki'}}]}


# ── a reader of the HCL the export writes ───────────────────────────
TOKEN = re.compile(r'\s*(?:(#[^\n]*)|("(?:[^"\\]|\\.)*")|(-?\d+)|([A-Za-z_][A-Za-z0-9_.\-]*)|(\S))')


def hcl_tokens(text):
    pos, out = 0, []
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            break
        pos = m.end()
        com, s, n, ident, sym = m.groups()
        if com:
            continue
        if s is not None:
            out.append(('str', json.loads(s).replace('$${', '${').replace('%%{', '%{')))
        elif n is not None:
            out.append(('num', int(n)))
        elif ident is not None:
            out.append(('id', ident))
        elif sym:
            out.append(('sym', sym))
    return out


def hcl_read(text):
    """[(block type, labels, body)] where body is {'attrs': {...}, 'blocks': [...]}."""
    toks = hcl_tokens(text)
    i = 0

    def value():
        nonlocal i
        kind, v = toks[i]
        i += 1
        if kind in ('str', 'num'):
            return v
        if kind == 'id':
            return {'true': True, 'false': False}.get(v, ('ref', v))
        if v == '[':
            out = []
            while toks[i] != ('sym', ']'):
                out.append(value())
                if toks[i] == ('sym', ','):
                    i += 1
            i += 1
            return out
        if v == '{':
            out = {}
            while toks[i] != ('sym', '}'):
                k = toks[i][1]
                i += 2                          # the key and '='
                out[k] = value()
            i += 1
            return out
        raise ValueError(f'not HCL the export writes: {v!r}')

    def body(end):
        nonlocal i
        b = {'attrs': {}, 'blocks': []}
        while i < len(toks) and toks[i] != end:
            name = toks[i][1]
            i += 1
            if toks[i] == ('sym', '='):
                i += 1
                b['attrs'][name] = value()
                continue
            labels = []
            while toks[i][0] == 'str':
                labels.append(toks[i][1])
                i += 1
            assert toks[i] == ('sym', '{'), toks[i]
            i += 1
            b['blocks'].append((name, labels, body(('sym', '}'))))
            i += 1
        return b
    return body(None)['blocks']


# ── a reader of the Puppet the export writes ────────────────────────
PTOKEN = re.compile(r"\s*(?:(#[^\n]*)|('(?:[^'\\]|\\.)*')|(-?\d+)|([A-Za-z_][A-Za-z0-9_:]*)|(=>|\S))")


def puppet_read(text):
    """{node: [(type, title, attrs)]}."""
    toks, pos = [], 0
    while pos < len(text):
        m = PTOKEN.match(text, pos)
        if not m or m.end() == pos:
            break
        pos = m.end()
        com, s, n, ident, sym = m.groups()
        if com:
            continue
        toks.append(('str', re.sub(r"\\(.)", r'\1', s[1:-1])) if s is not None else ('num', int(n)) if n is not None else ('id', ident) if ident else ('sym', sym))
    i, nodes = 0, {}

    def value():
        nonlocal i
        kind, v = toks[i]
        i += 1
        if kind in ('str', 'num'):
            return v
        if kind == 'id' and v in ('true', 'false'):
            return v == 'true'
        if v == '[':
            out = []
            while toks[i] != ('sym', ']'):
                out.append(value())
                if toks[i] == ('sym', ','):
                    i += 1
            i += 1
            return out
        raise ValueError(f'not Puppet the export writes: {v!r}')
    while i < len(toks):
        assert toks[i] == ('id', 'node'), toks[i]
        node = toks[i + 1][1]
        i += 3
        res = nodes.setdefault(node, [])
        while toks[i] != ('sym', '}'):
            rtype, title = toks[i][1], toks[i + 2][1]
            i += 4                              # type { 'title' :
            attrs = {}
            while toks[i] != ('sym', '}'):
                k = toks[i][1]
                i += 2                          # key =>
                attrs[k] = value()
                if toks[i] == ('sym', ','):
                    i += 1
            i += 1
            res.append((rtype, title, attrs))
        i += 1
    return nodes


class Export(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.db = dbfactory.make(self, Path(self.tmp) / 'index.db')
        self.conn = self.db.connect()
        self.db.migrate(self.conn)
        self.addCleanup(self.conn.close)

    def test_terraform_round_trip(self):
        name, text = wlexport.render(PLAN, 'terraform')
        self.assertEqual(name, 'workloads-web-tier.tf')
        blocks = hcl_read(text)
        res = {(lab[0], lab[1]): b for kind, lab, b in blocks if kind == 'resource'}
        providers = next(b for kind, _, b in blocks if kind == 'terraform')['blocks'][0][2]['attrs']
        self.assertEqual({k: v['source'] for k, v in providers.items()}, {'docker': 'kreuzwerker/docker', 'incus': 'lxc/incus', 'libvirt': 'dmacvicar/libvirt'})
        proxy = res[('docker_container', 'nas_proxy')]
        self.assertEqual(proxy['attrs']['image'], ('ref', 'docker_image.nas_proxy.image_id'))
        self.assertEqual(res[('docker_image', 'nas_proxy')]['attrs']['name'], 'caddy:2')
        ports = [(b['attrs']['ip'], b['attrs']['external'], b['attrs']['internal'], b['attrs']['protocol']) for k, _, b in proxy['blocks'] if k == 'ports']
        self.assertEqual(ports, [('127.0.0.1', 8443, 443, 'tcp'), ('0.0.0.0', 80, 80, 'tcp')])
        vols = [b['attrs'] for k, _, b in proxy['blocks'] if k == 'volumes']
        self.assertEqual(vols, [{'host_path': '/srv/caddy', 'container_path': '/data', 'read_only': True}])
        web = res[('docker_container', 'nas_wiki_web')]
        labels = {b['attrs']['label']: b['attrs']['value'] for k, _, b in web['blocks'] if k == 'labels'}
        self.assertEqual(labels, {'storageforge.managed': 'true', 'storageforge.stack': 'wiki', 'team': 'web', 'com.docker.compose.service': 'web'})
        c1 = res[('incus_instance', 'nas_c1')]['attrs']
        self.assertEqual((c1['image'], c1['config']['limits.cpu'], c1['config']['user.team']), ('images:debian/13', '2', 'web'))
        devs = {b['attrs']['name']: b['attrs']['properties'] for k, _, b in res[('incus_instance', 'nas_c1')]['blocks'] if k == 'device'}
        self.assertEqual(devs['sf-port-tcp-8080'], {'listen': 'tcp:0.0.0.0:8080', 'connect': 'tcp:127.0.0.1:80'})
        self.assertEqual(devs['root'], {'path': '/', 'pool': 'fast'})
        dom = res[('libvirt_domain', 'kvm_web_01')]
        self.assertEqual((dom['attrs']['memory'], dom['attrs']['cloudinit']), (4096, ('ref', 'libvirt_cloudinit_disk.kvm_web_01_seed.id')))
        g = next(b['attrs'] for k, _, b in dom['blocks'] if k == 'graphics')
        self.assertEqual(g['listen_address'], '127.0.0.1')
        seed = res[('libvirt_cloudinit_disk', 'kvm_web_01_seed')]['attrs']['user_data']
        self.assertEqual(json.loads(seed.split('\n', 1)[1])['users'][0]['ssh_authorized_keys'], [KEY])
        self.assertEqual(res[('libvirt_volume', 'kvm_web_01_root')]['attrs']['size'], 30 * 2**30)
        pve = res[('libvirt_domain', 'kvm_pve')]
        self.assertEqual(next(b['attrs'] for k, _, b in pve['blocks'] if k == 'network_interface'), {'bridge': 'br0'})
        self.assertIn([{'url': 'https://x.example/pve.iso'}], [[b['attrs']] for k, _, b in pve['blocks'] if k == 'disk'])
        self.assertIn('step dir on nas', text)                 # what has no counterpart is said, not dropped
        self.assertIn('only 10.0.0.0/8 may reach what it publishes', text)
        tofu = wlexport.render(PLAN, 'opentofu')[1]
        self.assertIn('tofu init', tofu)
        self.assertEqual(hcl_read(tofu), blocks)

    def test_puppet_round_trip(self):
        name, text = wlexport.render(PLAN, 'puppet')
        nodes = puppet_read(text)
        self.assertEqual(set(nodes), {'nas', 'kvm'})
        nas = {(t, title): a for t, title, a in nodes['nas']}
        run = nas[('docker::run', 'proxy')]
        self.assertEqual((run['image'], run['ports'], run['volumes'], run['restart']), ('caddy:2', ['127.0.0.1:8443:443/tcp', '0.0.0.0:80:80/tcp'], ['/srv/caddy:/data:ro'], 'always'))
        self.assertEqual(nas[('file', '/srv/stacks/wiki/compose.yaml')]['content'], changes.normalize(PLAN)['tasks'][1]['params']['compose'] + '\n')     # quotes and ${} kept
        self.assertEqual(nas[('docker_compose', 'wiki')]['compose_files'], ['/srv/stacks/wiki/compose.yaml', '/srv/stacks/wiki/storageforge.yaml'])
        self.assertEqual(json.loads(nas[('file', '/srv/stacks/wiki/storageforge.yaml')]['content'])['services']['web']['labels']['team'], 'web')
        inc = nas[('exec', 'incus c1')]
        self.assertEqual(inc['unless'], 'incus info c1')
        self.assertIn('-c limits.memory=1024MiB', inc['command'])
        kvm = {(t, title): a for t, title, a in nodes['kvm']}
        self.assertEqual(kvm[('exec', 'vm pve')]['unless'], 'virsh -c qemu:///system dominfo pve')
        self.assertIn('--network bridge=br0,model=virtio', kvm[('exec', 'vm pve')]['command'])
        self.assertIn('listen=127.0.0.1', kvm[('exec', 'vm web-01')]['command'])
        # 3.4-vm-create-puppet-seed: checksum-verified fetch, qemu-img overlay, seed files + cloud-localds, --import
        from storageforge_index import steps_vm
        self.assertIn(steps_vm.IMAGES['debian13'][2], kvm[('exec', 'vm-fetch web-01')]['command'])
        self.assertIn('sf_vm_fetch', kvm[('exec', 'vm-fetch web-01')]['command'])
        self.assertIn('qemu-img create -f qcow2', kvm[('exec', 'vm-disk web-01')]['command'])
        self.assertIn('/var/lib/libvirt/images/web-01-seed/user-data', [title for t, title in kvm if t == 'file'])
        self.assertIn('cloud-localds', kvm[('exec', 'vm-seed web-01')]['command'])
        self.assertIn('--import', kvm[('exec', 'vm web-01')]['command'])

    @unittest.skipUnless(shutil.which('tofu') or shutil.which('terraform'), 'needs tofu or terraform')
    def test_tofu_or_terraform_reads_it(self):
        tool = shutil.which('tofu') or shutil.which('terraform')
        p = subprocess.run([tool, 'fmt', '-'], input=wlexport.render(PLAN, 'opentofu')[1], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    @unittest.skipUnless(shutil.which('puppet'), 'needs puppet')
    def test_puppet_parses_it(self):
        f = Path(self.tmp) / 'w.pp'
        f.write_text(wlexport.render(PLAN, 'puppet')[1])
        p = subprocess.run(['puppet', 'parser', 'validate', str(f)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_the_route(self):
        from storageforge_index import server, users
        users.create(self.conn, 'root', 'a long enough password', 'admin')
        pid = changes.save_plan(self.conn, PLAN, 'root')
        c = server.create_app(server.App(self.db), 's' * 48).test_client()
        self.assertEqual(sign_in(c, 'root').status_code, 200)
        r = c.get(f'/api/changes/{pid}/export/terraform')
        self.assertEqual(r.status_code, 200)
        self.assertIn('workloads-web-tier.tf', r.headers['Content-Disposition'])
        self.assertIn('resource "docker_container" "nas_proxy"', r.get_data(as_text=True))
        self.assertIn("docker::run { 'proxy':", c.get(f'/api/changes/{pid}/export/puppet').get_data(as_text=True))
        self.assertEqual(c.get('/api/changes/999/export/puppet').status_code, 404)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action LIKE 'changes.export.%'"), 2)
        from storageforge_index import permissions
        self.assertEqual(permissions.required('GET', f'/api/changes/{pid}/export/opentofu'), 'plans.scripts')

    # ── CT-10a: the VM's cloud-init is vm-create's document ──────────
    def seed_of(self, params: dict, conn=None, plan: dict | None = None) -> dict:
        """The user_data of the one vm-create step, read back as the JSON it is."""
        plan = plan or {'name': 'one vm', 'tasks': [{'type': 'vm-create', 'host': 'kvm', 'params': {'name': 'web-01', 'image': 'debian13', 'ssh_key': KEY, **params}}]}
        res = {(lab[0], lab[1]): b for kind, lab, b in hcl_read(wlexport.render(plan, 'terraform', conn)[1]) if kind == 'resource'}
        ud = res[('libvirt_cloudinit_disk', 'kvm_web_01_seed')]['attrs']['user_data']
        self.assertTrue(ud.startswith('#cloud-config\n'), ud)
        return json.loads(ud.split('\n', 1)[1])

    def test_sudo_only_when_the_step_asks(self):
        """The script gives the login sudo only for sudo=nopasswd (its default); the export used to give it always."""
        self.assertNotIn('sudo', self.seed_of({'sudo': 'none'}, self.conn)['users'][0])
        for sudo in ('nopasswd', ''):
            with self.subTest(sudo=sudo):
                self.assertEqual(self.seed_of({'sudo': sudo}, self.conn)['users'][0]['sudo'], 'ALL=(ALL) NOPASSWD:ALL')

    def test_the_login_is_not_locked_so_alpine_takes_the_key(self):
        """OpenSSH without PAM (Alpine) refuses a key for a locked account, and cloud-init locks one that has no password."""
        for image in ('alpine324', 'debian13'):
            with self.subTest(image):
                u = self.seed_of({'image': image}, self.conn)['users'][0]
                self.assertIs(u['lock_passwd'], False)
                self.assertRegex(u['hashed_passwd'], r'^\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86}$')
        doc = self.seed_of({'image': 'alpine324', 'sudo': 'nopasswd'}, self.conn)
        self.assertEqual(doc['packages'], ['sudo'])             # Alpine's cloud image has no sudo
        self.assertNotIn('packages', self.seed_of({'image': 'alpine324', 'sudo': 'none'}, self.conn))
        self.assertNotIn('packages', self.seed_of({'image': 'debian13'}, self.conn))

    def test_the_guest_agent_is_installed_and_started(self):
        doc = self.seed_of({'image': 'alpine324', 'guest_agent': True}, self.conn)
        self.assertEqual(doc['packages'], ['sudo', 'qemu-guest-agent'])
        self.assertIn('qemu-guest-agent', doc['runcmd'][0][2])
        self.assertNotIn('runcmd', self.seed_of({'guest_agent': False}, self.conn))

    def test_two_exports_of_a_saved_plan_are_the_same_bytes(self):
        """libvirt_cloudinit_disk.user_data is ForceNew: a new random hash in each export would replace the seed and the VM on apply."""
        from storageforge_index import server, users
        users.create(self.conn, 'root', 'a long enough password', 'admin')
        pid = changes.save_plan(self.conn, PLAN, 'root')
        other = changes.save_plan(self.conn, {**PLAN, 'name': 'web tier 2'}, 'root')
        c = server.create_app(server.App(self.db), 's' * 48).test_client()
        self.assertEqual(sign_in(c, 'root').status_code, 200)
        dated = lambda t: re.sub(r', generated [^\n]*\.\n', ', generated DATE.\n', t, count=1)    # noqa: E731
        texts = [dated(c.get(f'/api/changes/{p}/export/{target}').get_data(as_text=True)) for p, target in ((pid, 'terraform'), (pid, 'terraform'), (other, 'terraform'), (pid, 'opentofu'))]
        self.assertEqual(texts[0], texts[1])
        hashes = [re.findall(r'hashed_passwd\\": \\"([^\\]+)\\"', t) for t in texts]
        self.assertEqual(len(hashes[0]), 1)
        self.assertNotEqual(hashes[0], hashes[2], 'each plan has its own')
        self.assertEqual(hashes[0], hashes[3], 'OpenTofu and Terraform export the same seed')
        self.assertEqual(hashes[0], [h for h in re.findall(r'hashed_passwd\\": \\"([^\\]+)\\"', wlexport.render(changes.get_plan(self.conn, pid), 'terraform', self.conn)[1])])

    def test_the_hash_is_keyed_by_the_controller(self):
        """A hash of nothing: no password was hashed. It depends on this controller's key (made once), the plan, the step and the user."""
        plan = {'id': 7, 'name': 'p', 'tasks': [{'id': 's1', 'type': 'vm-create', 'host': 'kvm', 'params': {'name': 'web-01', 'image': 'debian13', 'ssh_key': KEY}}]}
        first = self.seed_of({}, self.conn, plan)['users'][0]['hashed_passwd']
        key = self.conn.scalar("SELECT value_json FROM settings WHERE key = 'cloudinit.export_key'")
        self.assertRegex(json.loads(key), r'^[0-9a-f]{64}$')
        self.assertEqual(self.seed_of({}, self.conn, plan)['users'][0]['hashed_passwd'], first)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM settings WHERE key = 'cloudinit.export_key'"), 1)
        for change in ({'id': 8}, {'tasks': [{**plan['tasks'][0], 'id': 's2'}]}, {'tasks': [{**plan['tasks'][0], 'params': {**plan['tasks'][0]['params'], 'user': 'ops'}}]}):
            with self.subTest(change):
                self.assertNotEqual(self.seed_of({}, self.conn, {**plan, **change})['users'][0]['hashed_passwd'], first)
        self.conn.execute("UPDATE settings SET value_json = :v WHERE key = 'cloudinit.export_key'", {'v': json.dumps('0' * 64)})
        self.assertNotEqual(self.seed_of({}, self.conn, plan)['users'][0]['hashed_passwd'], first)

    def test_wlexport_coverage_docker_daemon_runtime_install_and_remove(self):
        from storageforge_index import steps_runtime
        plan = {'name': 'ops', 'tasks': [
            {'type': 'docker-daemon', 'host': 'nas', 'params': {'live_restore': 'on', 'icc': 'off'}},
            {'type': 'runtime-install', 'host': 'nas', 'params': {'runtime': 'docker', 'source': 'vendor'}},
            {'type': 'workload-remove', 'host': 'nas', 'params': {'runtime': 'docker', 'name': 'oldbox', 'confirm': 'oldbox'}},
            {'type': 'managed-workload-remove', 'host': 'nas', 'params': {'runtime': 'docker', 'name': 'oldstack', 'confirm': 'oldstack'}},
            {'type': 'ssh-pq-kex', 'host': 'nas', 'params': {}},
        ]}
        tf = wlexport.terraform(plan, 'terraform', self.conn)
        self.assertIn('docker-daemon on nas', tf)
        self.assertIn('runtime-install (docker) on nas', tf)
        self.assertIn('workload-remove', tf)
        self.assertIn('step ssh-pq-kex on nas', tf)
        self.assertNotIn('confirm', tf)
        pp = wlexport.puppet(plan, self.conn)
        nodes = puppet_read(pp)
        nas = {(t, title): a for t, title, a in nodes['nas']}
        self.assertIn(('exec', 'docker-daemon-merge'), nas)
        self.assertIn('doc.update(want)', nas[('exec', 'docker-daemon-merge')]['command'])
        self.assertIn('unless', nas[('exec', 'docker-daemon-merge')])
        self.assertIn(steps_runtime.DOCKER_APT_FPR, nas[('exec', 'docker-vendor-key')]['command'])
        self.assertEqual(nas[('package', 'docker-ce')]['ensure'], 'installed')
        self.assertEqual(nas[('docker::run', 'oldbox')]['ensure'], 'absent')
        self.assertEqual(nas[('docker_compose', 'oldstack')]['ensure'], 'absent')
        self.assertNotIn('confirm', pp)
        self.assertIn('step ssh-pq-kex', pp)

    def test_hf39_new_kinds_defects_fixed(self):
        plan = {'name': 'infra', 'tasks': [
            {'type': 'libvirt-network', 'host': 'kvm', 'params': {'name': 'iso', 'mode': 'isolated', 'address': '10.50.0.1/24', 'dhcp': '10.50.0.10-10.50.0.50', 'autostart': True}},
            {'type': 'libvirt-pool', 'host': 'kvm', 'params': {'name': 'vgpool', 'type': 'logical', 'source': 'vg0', 'autostart': True}},
            {'type': 'xo-vm', 'host': 'api:xo1', 'params': {'name': 'xo1', 'pool': 'pool1', 'template': 'tmpl1', 'user': 'admin', 'boot': False}},
        ]}
        tf = wlexport.terraform(plan, 'terraform', self.conn)
        blocks = hcl_read(tf)
        res = {(lab[0], lab[1]): b for kind, lab, b in blocks if kind == 'resource'}
        self.assertEqual(res[('libvirt_network', 'kvm_iso')]['attrs']['mode'], 'none')
        self.assertIn('DHCP range 10.50.0.10-10.50.0.50', tf)
        self.assertNotIn(('libvirt_pool', 'kvm_vgpool'), res)
        self.assertIn('source vg0', tf)
        xo = res[('xenorchestra_vm', 'api_xo1_xo1')]
        self.assertNotIn('memory_max', xo['attrs'])
        self.assertNotIn('cpus', xo['attrs'])
        self.assertEqual(xo['attrs']['power_state'], 'Halted')
        self.assertTrue(any(k == 'network' for k, _, _ in xo['blocks']))
        self.assertTrue(any(k == 'disk' for k, _, _ in xo['blocks']))
        pp = wlexport.puppet(plan, self.conn)
        nodes = puppet_read(pp)
        kvm = {(t, title): a for t, title, a in nodes['kvm']}
        self.assertIn('--source-name vg0 --target /dev/vg0', kvm[('exec', 'libvirt-pool vgpool')]['command'])
        self.assertIn(('file', '/etc/libvirt/qemu/networks/sf-iso.xml'), kvm)
        self.assertIn(('exec', 'libvirt-net-define iso'), kvm)
        self.assertIn('step xo-vm on api:xo1', pp)

    def test_podman_workloads_and_docker_ssh_pq_policy(self):
        from storageforge_index import pqpolicy
        pod_plan = {'name': 'pod', 'tasks': [
            {'type': 'container', 'host': 'nas', 'params': {'runtime': 'podman', 'name': 'caddy', 'image': 'caddy:2', 'publish': '8080:80'}},
            {'type': 'stack', 'host': 'nas', 'params': {'runtime': 'podman', 'name': 'wiki', 'compose': COMPOSE}},
        ]}
        tf = wlexport.terraform(pod_plan, 'terraform', self.conn)
        self.assertNotIn('kreuzwerker/docker', tf)
        self.assertIn('podman container caddy on nas', tf)
        self.assertIn('podman stack wiki on nas', tf)
        pp = wlexport.puppet(pod_plan, self.conn)
        self.assertNotIn('docker::run', pp)
        self.assertNotIn('docker_compose', pp)
        nas = {(t, title): a for t, title, a in puppet_read(pp)['nas']}
        self.assertIn(('file', '/etc/containers/systemd/caddy.container'), nas)
        self.assertEqual(nas[('service', 'caddy')]['ensure'], 'running')
        self.assertIn('podman compose', nas[('exec', 'podman-stack wiki')]['command'])

        # Docker provider ssh_opts: PQ-only for strict host, comment (no list) for host with exception
        dock_plan = {'name': 'dock', 'tasks': [
            {'type': 'container', 'host': 'nas', 'params': {'runtime': 'docker', 'name': 'web', 'image': 'nginx'}},
        ]}
        tf_strict = wlexport.terraform(dock_plan, 'terraform', self.conn)
        prov = next(b for k, lab, b in hcl_read(tf_strict) if k == 'provider' and lab == ['docker'])
        ssh_opts = prov['attrs']['ssh_opts']
        self.assertTrue(any('KexAlgorithms=' in o for o in ssh_opts))
        for classical in pqpolicy.CLASSICAL_KEX:
            self.assertNotIn(classical, tf_strict)
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas', 'nas', 'scan', '{}')")
        pqpolicy.grant(self.conn, 'host', 'nas', 'old openssh', 'root', days=30)
        tf_exc = wlexport.terraform(dock_plan, 'terraform', self.conn)
        prov_exc = next(b for k, lab, b in hcl_read(tf_exc) if k == 'provider' and lab == ['docker'])
        self.assertNotIn('ssh_opts', prov_exc['attrs'])
        self.assertIn('SSH key-exchange exception', tf_exc)
        for classical in pqpolicy.CLASSICAL_KEX:
            self.assertNotIn(classical, tf_exc)

    def test_pve_ct_and_pve_vm_in_puppet_never_export_secret(self):
        plan = {'name': 'pve', 'tasks': [
            {'type': 'pve-ct', 'host': 'pve1', 'params': {'vmid': '102', 'hostname': 'ct1', 'template': 'local:vztmpl/deb.tar.zst',
                                                          'storage': 'local-lvm', 'password_secret': 'ct_root_pw', 'ssh_key': KEY}},
            {'type': 'pve-vm', 'host': 'pve1', 'params': {'vmid': '100', 'name': 'vm1', 'storage': 'local-lvm', 'image': 'debian13'}},
            {'type': 'xo-vm', 'host': 'api:xo1', 'params': {'name': 'xo1', 'pool': 'p1', 'template': 't1'}},
        ]}
        pp = wlexport.puppet(plan, self.conn)
        self.assertIn('step xo-vm on api:xo1', pp)
        nodes = puppet_read(pp)
        self.assertEqual(set(nodes), {'pve1'})
        pve = {(t, title): a for t, title, a in nodes['pve1']}
        ct = pve[('exec', 'pve-ct ct1')]
        self.assertEqual(ct['unless'], 'pct status 102')
        self.assertNotIn('--password', ct['command'])
        self.assertNotIn('ct_root_pw', ct['command'])
        self.assertIn('ct_root_pw', pp)       # named only in the comment
        self.assertIn('--ssh-public-keys', ct['command'])
        vm = pve[('exec', 'pve-vm vm1')]
        self.assertEqual(vm['unless'], 'qm status 100')


if __name__ == '__main__':
    unittest.main()
