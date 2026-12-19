"""A NoCloud seed for a VM made in TrueNAS (CT-09, the second half, steps_truenas.py): built on the appliance over SSH and attached with
midclt, the owner's answer of 2026-11-26. TrueNAS takes no signed deploys, so the step is one StorageForge carries out itself, over SSH
with the vault key bound to the appliance for deploy.

What must hold: the check reads the index only and names what the appliance needs; a host the last scan does not call TrueNAS, a dataset
a share reaches and a template that names a vault secret are refused; the script carries the files as base64 words only, and a report
writes nothing; an apply writes the seed under umask 077 and attaches it once; no key bound for deploy sends nothing; the audit holds a
hash of the user-data, never its text. The light classes run on PostgreSQL too (dbfactory). Bash runs the script against stand-ins for
midclt, zfs and the image writers, in the medium block.

Where the shapes come from: TrueNAS 25.10's middleware (vm.query with its devices and status.state, vm.device.create with
attributes.dtype CDROM or RAW, sharing.smb.query and sharing.nfs.query with path). CT-13 proves them against sf-truenas."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import contextlib
import json
import os
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

try:
    from test_apiconn import Base
except ImportError:      # run as tests.test_x from the project folder
    from tests.test_apiconn import Base
from storageforge_index import apiconn, apiread, changes, cloudinit, cloudinit_store, deploy, preflight, steps_truenas

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0b8f8l1bXQpZk9zv3mWm0n5c6bZ1kW0bq8hGxW0aB gabe@laptop'
WEB = {'note': 'web servers', 'packages': ['zz-only-in-the-template'], 'network': {'mode': 'dhcp'},
       'users': [{'name': 'deploy', 'ssh_keys': [{'pubkey': KEY}]}]}
SECRET = {'users': [{'name': 'deploy', 'sudo': 'password', 'password_secret': 'web-admin-pw'}]}
INV = json.dumps({'packages': 'pm none\nhave bash\nprobed 1\ninit systemd\nplatform truenas 25.10.1\n'})


class Seed(Base):
    def setUp(self):
        super().setUp()
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('nas', '10.0.0.9', 'scan', :i)", {'i': INV})
        self.conn.execute("INSERT INTO hosts (hostname, ssh_host, ssh_user, inventory_json) VALUES ('kvm', 'kvm', 'scan', '{}')")

    def task(self, host='nas', **over):
        p = {'name': 'web01', 'dataset': 'tank/seeds', 'user': 'gabe', 'ssh_key': KEY, 'sudo': 'nopasswd', **over}
        return {'id': 't1', 'type': 'truenas-seed', 'host': host, 'params': p}

    def plan(self, *tasks, pid=7):
        body = changes.normalize(changes.prepare(self.conn, {'name': 'seed plan', 'tasks': list(tasks) or [self.task()]}))
        body['id'] = pid
        return body

    def items(self, plan=None):
        return [(i['level'], i['text']) for i in changes.check(self.conn, plan or self.plan())['tasks'][0]['items']]

    def connection(self, shares=(), mountpoint='/mnt/tank/seeds', name='nas-api'):
        row = apiconn.add(self.v, self.conn, 'truenas', name, self.fake.url, 'storageforge', '1-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd', 'gabe', host='nas')
        objs = [('dataset', 'tank/seeds', {'name': 'tank/seeds', 'mountpoint': mountpoint})]
        objs += [('share', f'{proto}:{path}:', {'protocol': proto, 'name': name, 'path': path}) for proto, name, path in shares]
        apiread.store_objects(self.conn, row['conn_id'], objs, 1)
        self.conn.execute('UPDATE platform_connections SET read_at = 1, read_ok = 1 WHERE conn_id = :i', {'i': row['conn_id']})


class TheRender(unittest.TestCase):
    VM = {'name': 'web01', 'user': 'gabe', 'ssh_key': KEY, 'sudo': 'nopasswd', 'guest_agent': True}

    def test_login_only_is_vm_creates_login_without_the_guest_agent(self):
        r = cloudinit.render(None, self.VM, 'truenas')
        self.assertEqual(r.files, cloudinit.render(None, {**self.VM, 'guest_agent': False}, 'vm-create').files)
        self.assertEqual(r.slots, ['randhash:gabe', 'stamp'])

    def test_a_template_renders_with_the_login_first_and_a_meta_data(self):
        body = cloudinit.check(WEB)[0]
        r = cloudinit.render(body, {**self.VM, 'values': {}, 'keys': {}}, 'truenas')
        doc = yaml.safe_load(r.files['user-data'])
        self.assertEqual([u['name'] for u in doc['users']], ['gabe', 'deploy'])
        self.assertNotIn('qemu-guest-agent', doc['packages'])
        self.assertTrue(r.files['meta-data'].startswith(b'instance-id: sf-web01-'))
        self.assertEqual(yaml.safe_load(r.files['network-config'])['version'], 2)

    def test_a_secret_is_refused_with_the_reason(self):
        with self.assertRaisesRegex(cloudinit.TemplateError, 'TrueNAS refuses secrets in a template, since .*signed runner'):
            cloudinit.render(cloudinit.check(SECRET)[0], {**self.VM, 'values': {}, 'keys': {}}, 'truenas')
        fit = {x['system']: x for x in cloudinit_store.fits(cloudinit.check(SECRET)[0])}
        self.assertFalse(fit['TrueNAS']['ok'])
        self.assertTrue({x['system']: x for x in cloudinit_store.fits(cloudinit.check(WEB)[0])}['TrueNAS']['ok'])


class TheCheck(Seed):
    def test_the_check_names_what_the_appliance_needs_and_how_it_runs(self):
        items = self.items()
        self.assertFalse([i for i in items if i[0] == 'crit'], items)
        text = ' '.join(t for _, t in items)
        for need in ('midclt', 'zfs', 'jq', 'xorriso', 'mkfs.vfat', 'CIDATA', 'CD-ROM', 'raw disk'):
            self.assertIn(need, text)
        self.assertIn('over SSH as root', text)
        self.assertIn('bound to it for deploy', text)
        self.assertIn('no TrueNAS connection has read the shares of nas', text)
        self.assertIn('first boot: the login account gabe only', text)

    def test_a_host_that_is_not_truenas_or_not_scanned_is_refused(self):
        for host, why in (('kvm', 'does not say it is one'), ('nope', 'nope has not been scanned')):
            crit = [t for lv, t in self.items(self.plan(self.task(host=host))) if lv == 'crit']
            self.assertTrue(any(why in c for c in crit), crit)

    def test_a_dataset_a_share_reaches_is_refused(self):
        self.connection(shares=[('smb', 'media', '/mnt/tank/media')])
        self.assertIn('no SMB or NFS share reaches tank/seeds', ' '.join(t for _, t in self.items()))
        for n, share in enumerate((('smb', 'all', '/mnt/tank'), ('nfs', None, '/mnt/tank/seeds'), ('nfs', None, '/mnt/tank/seeds/sub'))):
            self.conn.execute('DELETE FROM platform_objects')
            self.conn.execute('DELETE FROM platform_connections')
            self.connection(shares=[share], name=f'nas-api{n}')
            crit = [t for lv, t in self.items() if lv == 'crit']
            self.assertTrue(any('anyone who may read the share would read the seed' in c and share[2] in c for c in crit), (share, crit))

    def test_a_template_is_pinned_and_one_with_a_secret_is_refused(self):
        cloudinit_store.save(self.conn, 'web-base', WEB, 'gabe')
        plan = self.plan(self.task(cloudinit='web-base'))
        self.assertRegex(plan['tasks'][0]['params']['cloudinit'], r'^web-base@1:[0-9a-f]{64}$')
        self.assertTrue(any(lv == 'ok' and 'first boot from web-base v1' in t for lv, t in self.items(plan)))
        cloudinit_store.save(self.conn, 'with-pw', SECRET, 'gabe')
        crit = [t for lv, t in self.items(self.plan(self.task(cloudinit='with-pw'))) if lv == 'crit']
        self.assertTrue(any('TrueNAS refuses secrets' in c for c in crit), crit)

    def test_a_vm_name_is_letters_and_digits(self):
        for bad in ('web-01', 'web_01', 'web 01', ''):
            with self.assertRaises(ValueError, msg=bad):
                self.plan(self.task(name=bad))

    def test_the_plan_script_and_playbook_carry_no_line_for_it(self):
        plan = self.plan(self.task(), {'type': 'dir', 'host': 'kvm', 'params': {'path': '/srv/a'}})
        text = changes.script(self.conn, plan)
        self.assertNotIn(' truenas-seed ', text)
        self.assertIn('runs in the StorageForge controller', text)
        self.assertIn('runs in the StorageForge controller', changes.ansible(self.conn, plan))
        items = changes.deploy_items(self.db, self.conn, plan, 'report', 'gabe')
        self.assertEqual([(it['host'], 'work' in it) for it in items], [('nas', True), ('kvm', False)])

    def test_a_step_after_it_on_the_same_host_keeps_its_script_and_preflight_refuses_it(self):
        snap = {'type': 'zfs-snapshot', 'host': 'nas', 'params': {'dataset': 'tank/seeds', 'name': 'pre'}}
        for tasks in ((self.task(), snap), (snap, self.task())):
            items = changes.deploy_items(self.db, self.conn, self.plan(*tasks), 'apply', 'gabe')
            self.assertEqual(sorted((it['host'], 'work' in it) for it in items), [('nas', False), ('nas', True)], tasks[0]['type'])
            on_hosts = [it['host'] for it in items if 'work' not in it]
            self.assertTrue(any('nas' == b['host'] for b in preflight.blockers(self.conn, on_hosts, 'changes')), tasks[0]['type'])


class TheScript(Seed):
    def test_the_files_are_base64_words_and_the_script_parses(self):
        cloudinit_store.save(self.conn, 'web-base', WEB, 'gabe')
        plan = self.plan(self.task(cloudinit='web-base'))
        text, r, pinned = steps_truenas.script(self.conn, plan['tasks'][0], 'report')
        self.assertNotIn('zz-only-in-the-template', text)
        self.assertIn(cloudinit.word(r.files['user-data']), text)
        self.assertIn('\nAPPLY=0\n', text)
        self.assertIn("t_truenas_seed web01 tank/seeds ", text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True).returncode, 0)
        sc = shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(os.sys.executable).parent))
        if sc:
            got = subprocess.run([sc, '--severity=error', '-s', 'bash', '-'], input=text, capture_output=True, text=True)
            self.assertEqual(got.returncode, 0, got.stdout)
        self.assertIn('\nAPPLY=1\n', steps_truenas.script(self.conn, plan['tasks'][0], 'apply')[0])


class TheRun(Seed):
    def fake_session(self, rc=0, output='  ok        attached /mnt/tank/seeds/sf-web01-seed.iso to VM web01 as a CD-ROM\n'):
        sent = []
        b = mock.Mock(user='admin', key_name='nas-deploy', fingerprint='SHA256:nasdeploy')

        @contextlib.contextmanager
        def session(db, conn, host, log=None):
            self.assertEqual(host, 'nas')
            yield (lambda text: (sent.append(text), (rc, output))[1]), b
        return mock.patch.object(steps_truenas, 'session', session), sent

    def go(self, mode, plan=None):
        plan = plan or self.plan()
        out = []
        rc = steps_truenas.run(self.db, self.conn, plan, plan['tasks'][0], mode, 'gabe', out)
        return rc, ''.join(out)

    def test_a_report_sends_the_script_once_and_audits_no_write(self):
        patch, sent = self.fake_session(output='  missing   would: write the seed\n')
        with patch:
            rc, out = self.go('report')
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(sent), 1)
        self.assertIn('\nAPPLY=0\n', sent[0])
        self.assertIn('would: write the seed', out)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'truenas.seed'"), 0)

    def test_an_apply_is_audited_with_a_hash_of_the_user_data_never_its_text(self):
        cloudinit_store.save(self.conn, 'web-base', WEB, 'gabe')
        patch, sent = self.fake_session()
        with patch:
            rc, out = self.go('apply', self.plan(self.task(cloudinit='web-base')))
        self.assertEqual(rc, 0, out)
        self.assertIn('\nAPPLY=1\n', sent[0])
        rows = self.conn.dicts("SELECT outcome, target_host, key_fingerprint, detail_json FROM audit_log WHERE action = 'truenas.seed'")
        self.assertEqual([(r['outcome'], r['target_host'], r['key_fingerprint']) for r in rows], [('ok', 'nas', 'SHA256:nasdeploy')])
        detail = json.loads(rows[0]['detail_json'])
        self.assertEqual((detail['vm'], detail['dataset'], detail['account'], detail['cloudinit'], detail['attached']),
                         ('web01', 'tank/seeds', 'admin', 'web-base v1', True))
        self.assertRegex(detail['user_data_sha256'], r'^[0-9a-f]{64}$')
        self.assertNotIn('zz-only-in-the-template', rows[0]['detail_json'])

    def test_a_failed_run_is_a_failure_and_is_audited(self):
        patch, _ = self.fake_session(rc=1, output='  conflict  VM web01 is RUNNING\n')
        with patch:
            rc, out = self.go('apply')
        self.assertEqual(rc, 1)
        self.assertIn('VM web01 is RUNNING', out)
        self.assertEqual([r['outcome'] for r in self.conn.dicts("SELECT outcome FROM audit_log WHERE action = 'truenas.seed'")], ['failed'])

    def test_what_the_check_refuses_sends_nothing(self):
        cloudinit_store.save(self.conn, 'with-pw', SECRET, 'gabe')
        self.connection(shares=[('smb', 'all', '/mnt/tank')])
        patch, sent = self.fake_session()
        with patch:
            for plan in (self.plan(self.task(cloudinit='with-pw')), self.plan(), self.plan(self.task(host='kvm'))):
                rc, out = self.go('apply', plan)
                self.assertEqual(rc, 1, out)
                self.assertIn('conflict', out)
        self.assertEqual(sent, [])

    def test_no_key_bound_for_deploy_sends_nothing(self):
        rc, out = self.go('apply')
        self.assertEqual(rc, 1)
        self.assertIn('no vault key is bound to nas for deploy', out)
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM audit_log WHERE action = 'truenas.seed'"), 0)

    def test_a_deploy_runs_it_in_the_controller(self):
        patch, sent = self.fake_session()
        item = changes.deploy_items(self.db, self.conn, self.plan(), 'apply', 'gabe')[0]
        args = {k: v for k, v in item.items() if k not in ('on_ok', 'on_fail', 'phase')}
        with patch:
            res = deploy.run_in_controller(self.db, actor='gabe', **args)
        self.assertEqual(res['status'], 'ok', res['output'])
        row = self.conn.one('SELECT host, kind, mode, status FROM deploy_runs WHERE run_id = :r', {'r': res['run_id']})
        self.assertEqual((row['host'], row['kind'], row['mode'], row['status']), ('nas', 'changes', 'apply', 'ok'))
        self.assertEqual(len(sent), 1)


# stand-ins for what TrueNAS has: midclt answers from files in $FAKE and logs each call, zfs gives the dataset's mount point
MIDCLT = r'''#!/bin/bash
printf '%s\n' "$*" >>"$LOG"
[[ $1 == call ]] || exit 2
case $2 in
  sharing.smb.query) cat "$FAKE/smb" 2>/dev/null || echo '[]' ;;
  sharing.nfs.query) cat "$FAKE/nfs" 2>/dev/null || echo '[]' ;;
  vm.query) cat "$FAKE/vms" ;;
  vm.device.create) [[ -e $FAKE/attach-fails ]] && { echo 'ValidationError: no'; exit 1; }; printf '%s' "$3" >"$FAKE/attached"; echo '{"id": 42}' ;;
  *) exit 2 ;;
esac
'''
ZFS = r'''#!/bin/bash
[[ "$*" == "get -H -o value mountpoint tank/seeds" ]] && { cat "$FAKE/mountpoint"; exit 0; }
exit 1
'''
# an image writer that keeps what it was given, so the test can read the seed's files, and makes the seed with the umask it runs under
XORRISO = r'''#!/bin/bash
printf 'xorriso %s\n' "$*" >>"$LOG"
out=; files=(); while (($#)); do case $1 in -o) out=$2; shift ;; -as|-volid) shift ;; -*) ;; *) files+=("$1") ;; esac; shift; done
mkdir -p "$FAKE/seed"; cp -- "${files[@]}" "$FAKE/seed/"; : >"$out"
'''
MKFS_VFAT = r'''#!/bin/bash
printf 'mkfs.vfat %s\n' "$*" >>"$LOG"
: >"$4"
'''
MCOPY = r'''#!/bin/bash
printf 'mcopy %s\n' "$*" >>"$LOG"
mkdir -p "$FAKE/seed"; shift 3; for f; do [[ $f == :: ]] || cp -- "$f" "$FAKE/seed/"; done
'''
REAL = ('bash', 'base64', 'sha256sum', 'date', 'mktemp', 'rm', 'head', 'tr', 'cat', 'jq', 'cp', 'mkdir', 'rmdir', 'awk', 'cut', 'grep', 'sed', 'mv')


@unittest.skipUnless(shutil.which('jq'), 'the script reads midclt answers with jq, which TrueNAS has')
class Bash(Seed):
    """The script as the appliance runs it, against stand-ins: what it reads, what it writes, and what it sends to midclt."""

    def setUp(self):
        super().setUp()
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin, self.fake, self.tmp2 = self.d / 'bin', self.d / 'fake', self.d / 'tmp'
        self.mp = self.d / 'mnt' / 'seeds'
        for p in (self.bin, self.fake, self.tmp2, self.mp):
            p.mkdir(parents=True)
        for name in REAL:
            (self.bin / name).symlink_to(shutil.which(name))
        self.stub('midclt', MIDCLT)
        self.stub('zfs', ZFS)
        (self.fake / 'mountpoint').write_text(f'{self.mp}\n')
        self.vms('STOPPED')

    def stub(self, name, text):
        (self.bin / name).write_text(text)
        (self.bin / name).chmod(0o755)

    def vms(self, state, devices=()):
        (self.fake / 'vms').write_text(json.dumps([{'id': 3, 'name': 'web01', 'status': {'state': state}, 'devices': list(devices)}]) if state else '[]')

    def run_script(self, mode, task=None):
        text = steps_truenas.script(self.conn, task or self.plan()['tasks'][0], mode)[0]
        got = subprocess.run([str(self.bin / 'bash'), '-s'], input=text, capture_output=True, text=True, timeout=60,
                             env={'PATH': str(self.bin), 'LOG': str(self.d / 'log'), 'FAKE': str(self.fake), 'TMPDIR': str(self.tmp2), 'HOME': str(self.d)})
        return got.returncode, got.stdout + got.stderr

    def log(self):
        return (self.d / 'log').read_text() if (self.d / 'log').exists() else ''

    def test_a_report_says_what_it_would_write_and_writes_nothing(self):
        self.stub('xorriso', XORRISO)
        rc, out = self.run_script('report')
        self.assertEqual(rc, 0, out)
        self.assertIn(f'VM web01 (3) is stopped: its seed {self.mp}/sf-web01-seed.iso, written with xorriso, attached as a CD-ROM', out)
        self.assertIn('would: write the seed', out)
        self.assertIn('info: user-data: sha256 ', out.replace('  info      ', 'info: '))
        self.assertNotIn('vm.device.create', self.log())
        self.assertNotIn('xorriso -as', self.log())
        self.assertEqual(list(self.mp.iterdir()), [])
        self.assertEqual(list(self.tmp2.iterdir()), [])

    def test_an_apply_writes_an_iso_seed_root_alone_and_attaches_it_as_a_cd_rom(self):
        self.stub('xorriso', XORRISO)
        cloudinit_store.save(self.conn, 'web-base', WEB, 'gabe')
        rc, out = self.run_script('apply', self.plan(self.task(cloudinit='web-base'))['tasks'][0])
        self.assertEqual(rc, 0, out)
        seed = self.mp / 'sf-web01-seed.iso'
        self.assertEqual(stat.S_IMODE(seed.stat().st_mode), 0o600)
        self.assertEqual(json.loads((self.fake / 'attached').read_text()), {'vm': 3, 'attributes': {'dtype': 'CDROM', 'path': str(seed)}})
        self.assertIn('-volid cidata', self.log())
        self.assertEqual(sorted(p.name for p in (self.fake / 'seed').iterdir()), ['meta-data', 'network-config', 'user-data'])
        ud = (self.fake / 'seed' / 'user-data').read_text()
        self.assertNotIn('@@SF:', ud)
        doc = yaml.safe_load(ud)
        self.assertEqual([u['name'] for u in doc['users']], ['gabe', 'deploy'])
        self.assertRegex(doc['users'][0]['hashed_passwd'], cloudinit.CRYPT_HASH.pattern)
        self.assertRegex((self.fake / 'seed' / 'meta-data').read_text(), r'^instance-id: sf-web01-\d{8}-\d{6}\nlocal-hostname: web01\n$')
        self.assertIn(f'attached {seed} to VM web01 as a CD-ROM (device 42)', out)
        self.assertEqual(list(self.tmp2.iterdir()), [])

    def test_without_an_iso_writer_a_vfat_image_is_attached_as_a_raw_disk(self):
        self.stub('mkfs.vfat', MKFS_VFAT)
        self.stub('mcopy', MCOPY)
        rc, out = self.run_script('apply')
        self.assertEqual(rc, 0, out)
        seed = self.mp / 'sf-web01-seed.img'
        self.assertEqual(stat.S_IMODE(seed.stat().st_mode), 0o600)
        self.assertIn(f'mkfs.vfat -n CIDATA -C {seed} 2048', self.log())
        self.assertEqual(json.loads((self.fake / 'attached').read_text())['attributes'], {'dtype': 'RAW', 'path': str(seed), 'type': 'AHCI', 'exists': True})
        self.assertEqual(sorted(p.name for p in (self.fake / 'seed').iterdir()), ['meta-data', 'user-data'])

    def test_what_the_script_refuses_writes_nothing(self):
        self.stub('xorriso', XORRISO)
        cases = [
            ('no writer', lambda: (self.bin / 'xorriso').unlink(), 'no xorriso, genisoimage, mkisofs or mkfs.vfat'),
            ('shared', lambda: (self.fake / 'smb').write_text(json.dumps([{'path': str(self.mp.parent)}])), 'anyone who may read the share would read the seed'),
            ('nfs below', lambda: (self.fake / 'nfs').write_text(json.dumps([{'path': str(self.mp / 'x')}])), 'anyone who may read the share would read the seed'),
            ('running', lambda: self.vms('RUNNING'), 'VM web01 is RUNNING'),
            ('no vm', lambda: self.vms(None), 'there is no VM named web01'),
            ('in the way', lambda: (self.mp / 'sf-web01-seed.iso').write_text('x'), 'never writes over a file'),
            ('no dataset', lambda: (self.fake / 'mountpoint').write_text('-\n'), 'dataset tank/seeds is not on this appliance'),
        ]
        for name, make, why in cases:
            with self.subTest(name):
                for f in ('smb', 'nfs', 'attached'):
                    (self.fake / f).unlink(missing_ok=True)
                for f in self.mp.iterdir():
                    f.unlink()
                self.stub('xorriso', XORRISO)
                self.vms('STOPPED')
                (self.fake / 'mountpoint').write_text(f'{self.mp}\n')
                make()
                before = set(self.mp.iterdir())
                rc, out = self.run_script('apply')
                self.assertEqual(rc, 1, out)
                self.assertIn(why, out)
                self.assertFalse((self.fake / 'attached').exists())
                self.assertEqual(set(self.mp.iterdir()), before)

    def test_a_seed_the_vm_has_is_left_as_it_is(self):
        self.stub('xorriso', XORRISO)
        seed = self.mp / 'sf-web01-seed.iso'
        seed.write_text('x')
        self.vms('RUNNING', [{'id': 7, 'attributes': {'dtype': 'CDROM', 'path': str(seed)}}])
        rc, out = self.run_script('apply')
        self.assertEqual(rc, 0, out)
        self.assertIn('this step attached it, so nothing is done again', out)
        self.assertNotIn('vm.device.create', self.log())

    def test_a_seed_that_cannot_be_attached_is_removed_again(self):
        self.stub('xorriso', XORRISO)
        (self.fake / 'attach-fails').touch()
        rc, out = self.run_script('apply')
        self.assertEqual(rc, 1, out)
        self.assertIn('TrueNAS did not attach the seed to VM web01', out)
        self.assertEqual(list(self.mp.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
