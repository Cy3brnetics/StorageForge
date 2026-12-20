"""A cloud-init template on an Incus step (design 2026-11-26-cloud-init-templates, CT-07).

The incus step names a template in its cloudinit field, as vm-create does, and its plan's save pins it. The rendered user-data and
network-config go into an instance config (cloud-init.user-data, cloud-init.network-config) that reaches t_incus as one base64 word after
the ports word, never as words of the incus init argv: the script decodes it into a 0600 file, fills its slots and gives it to incus
init on its standard input. The image must carry cloud-init (an images: alias of the cloud variant): the check reads the image's name,
the script its variant before it makes anything. The report reads each profile's own cloud-init keys, which the instance's replace.
Incus refuses a template that names a vault secret. A step without a template keeps its script line. Runs on PostgreSQL too (dbfactory).
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

try:
    import test_cloudinit_vmcreate as tv
    import test_workload_steps as tw
except ImportError:      # run as tests.test_x from the project folder
    from tests import test_cloudinit_vmcreate as tv
    from tests import test_workload_steps as tw
from storageforge_index import changes, cloudinit, cloudinit_store as store, secretstore, steps_workloads as wl

WEB = {'note': 'web servers', 'packages': ['nginx'],
       'users': [{'name': 'deploy', 'groups': ['adm'], 'ssh_keys': [{'vault_key': 'deploy-key'}]}],
       'params': [{'name': 'address', 'kind': 'cidr', 'required': True}],
       'network': {'mode': 'static', 'interfaces': [{'match': 'eth0', 'addresses': ['{address}'], 'gateway4': '10.0.4.1'}]}}
VALUES = 'address=10.0.4.21%2F24'
CRYPT = r'^\$6\$[A-Za-z0-9./]{16}\$[A-Za-z0-9./]{86}$'


def incus(**p):
    return {'type': 'incus', 'host': 'nas', 'params': {'name': 'c1', 'image': 'images:debian/13/cloud', 'publish': '8080:80', **p}}


def templ(**p):
    return incus(**{'cloudinit': 'web-base', 'cloudinit_values': VALUES, **p})


def plan(*tasks):
    return {'name': 'incus test', 'tasks': list(tasks)}


class Base(tw.Db):
    def setUp(self):
        super().setUp()
        tv.vault_key(self.conn, 'deploy-key', tv.OTHER)
        store.save(self.conn, 'web-base', WEB, 'ann')

    def saved(self, *tasks) -> dict:
        self.n = getattr(self, 'n', 0) + 1
        return changes.get_plan(self.conn, changes.save_plan(self.conn, {**plan(*tasks), 'name': f'incus test {self.n}'}, 'ann'))

    def run_line(self, p) -> str:
        text = changes.script(self.conn, p)
        a = text.index('\nrun 1 ') + 1
        return text[a:text.index(changes.CHANGE_TAIL, a)]

    def words(self, p) -> list[str]:
        return shlex.split(self.run_line(p))[5:]

    def items(self, *tasks):
        return [(it['level'], it['text']) for it in changes.check(self.conn, changes.normalize(changes.prepare(self.conn, plan(*tasks))))['tasks'][0]['items']]


class Fields(Base):
    def test_the_fields_are_added_and_are_no_words_of_the_function(self):
        f = {x['name']: x for x in changes.TYPES['incus']['fields']}
        self.assertTrue(f['cloudinit']['added'] and f['cloudinit_values']['added'])
        self.assertEqual(f['cloudinit']['kind'], 'cloudinit')
        self.assertNotIn('cloudinit', wl.INCUS_ARGS)
        self.assertNotIn('cloudinit_values', wl.INCUS_ARGS)

    def test_the_save_pins_the_template(self):
        p = self.saved(templ())['tasks'][0]['params']
        self.assertRegex(p['cloudinit'], r'^web-base@1:[0-9a-f]{64}$')

    def test_a_step_without_a_template_keeps_its_hash_and_its_line(self):
        plain = self.saved(incus())
        bare = {'tasks': [{**plain['tasks'][0], 'params': {k: v for k, v in plain['tasks'][0]['params'].items() if k not in ('cloudinit', 'cloudinit_values')}}]}
        self.assertEqual(changes.plan_hash(plain), changes.plan_hash(bare))
        self.assertEqual(len(self.words(plain)), len(wl.INCUS_ARGS) + 1, 'the ports word only')
        self.assertEqual(self.run_line(plain), self.run_line(changes.normalize({**bare, 'name': 'bare'})))

    def test_incus_is_a_system_a_template_fits_unless_it_names_a_secret(self):
        fit = {x['step']: x for x in store.fits(cloudinit.check(WEB)[0])}
        self.assertEqual(fit['incus']['system'], 'Incus')
        self.assertTrue(fit['incus']['ok'])
        secret = cloudinit.check({'users': [{'name': 'ops', 'sudo': 'password', 'password_secret': 'ops-pw'}]})[0]
        fit = {x['step']: x for x in store.fits(secret)}
        self.assertFalse(fit['incus']['ok'])
        self.assertIn('vault secret ops-pw', fit['incus']['reason'])


class Config(unittest.TestCase):
    """cloudinit.incus_config: the instance config incus init reads on its standard input."""

    def render(self, body, **vm):
        values = {'address': '10.0.4.21/24'} if body.get('params') else {}
        return cloudinit.render(cloudinit.check(body)[0], {'name': 'c1', 'values': values, 'keys': {'deploy-key': tv.OTHER}, **vm}, 'incus')

    def test_it_holds_the_rendered_files_as_they_are(self):
        r = self.render(WEB)
        doc = yaml.safe_load(cloudinit.incus_config(r))
        self.assertEqual(doc, {'config': {'cloud-init.user-data': r.files['user-data'].decode(),
                                          'cloud-init.network-config': r.files['network-config'].decode()}})

    def test_without_a_network_it_holds_the_user_data_only(self):
        r = self.render({'packages': ['htop']})
        self.assertEqual(list(yaml.safe_load(cloudinit.incus_config(r))['config']), ['cloud-init.user-data'])

    def test_a_slot_stays_as_its_marker_and_is_filled_in_place(self):
        r = self.render({'users': [{'name': 'ops'}]})
        text = cloudinit.incus_config(r)
        self.assertIn(b'@@SF:randhash:ops@@', text)
        filled = cloudinit.fill(text, {'randhash:ops': '$6$abcdefghijklmnop$' + 'x' * 86})
        ud = yaml.safe_load(yaml.safe_load(filled)['config']['cloud-init.user-data'])
        self.assertEqual(ud['users'][0]['hashed_passwd'], '$6$abcdefghijklmnop$' + 'x' * 86)

    def test_hostile_text_stays_text(self):
        hostile = 'a: b\n  "q" \'x\' \\ $(id) `id` ${X} %{ y } - [z]\n#c\n' + '  \x85 \U0001F600 \t end'
        r = self.render({'write_files': [{'path': '/etc/x', 'content': hostile}], 'runcmd': [['sh', '-c', hostile.replace('\n', ' ')]]})
        doc = yaml.safe_load(cloudinit.incus_config(r))
        self.assertEqual(doc['config']['cloud-init.user-data'], r.files['user-data'].decode())
        self.assertEqual(yaml.safe_load(doc['config']['cloud-init.user-data'])['write_files'][0]['content'], hostile)


class Script(Base):
    def test_the_instance_config_and_the_label_come_after_the_ports_word(self):
        p = self.saved(templ())
        words = self.words(p)
        n = len(wl.INCUS_ARGS)
        self.assertEqual(len(words), n + 3)
        self.assertEqual(words[n], '8080/tcp')
        self.assertRegex(words[n + 1], r'^[A-Za-z0-9+/]+=*$')
        self.assertTrue(words[n + 2].startswith('web-base v1, '), words[n + 2])
        r = cloudinit.render(store.load(self.conn, 'web-base', 1), {**p['tasks'][0]['params'], 'values': {'address': '10.0.4.21/24'},
                                                                    'keys': {'deploy-key': ' '.join(tv.OTHER.split()[:2])}}, 'incus')
        self.assertEqual(base64.b64decode(words[n + 1]), cloudinit.incus_config(r))
        ud = yaml.safe_load(r.files['user-data'].decode())
        self.assertEqual([u['name'] for u in ud['users']], ['deploy'], 'no login account of the step: the template\'s users are all the users')
        self.assertEqual(ud['hostname'], 'c1')

    def test_a_name_that_was_never_pinned_never_reaches_a_host(self):
        with self.assertRaisesRegex(ValueError, 'save the plan to pin web-base'):
            changes.script(self.conn, plan(templ()))

    def test_a_template_with_a_secret_is_refused(self):
        store.save(self.conn, 'with-pw', {'users': [{'name': 'ops', 'sudo': 'password', 'password_secret': 'ops-pw'}]}, 'ann')
        body = self.saved(incus(cloudinit='with-pw'))
        with self.assertRaisesRegex(ValueError, 'Incus refuses secrets in a template'):
            changes.script(self.conn, body)
        self.assertEqual(secretstore.plan_secrets(self.conn, body), {}, 'nothing is released for it')
        items = [(i['level'], i['text']) for i in changes.check(self.conn, body)['tasks'][0]['items']]
        self.assertTrue(any(lv == 'crit' and 'the password of ops is vault secret ops-pw: Incus refuses secrets in a template' in t for lv, t in items), items)

    def test_no_template_byte_is_bash_text(self):
        canary = '$(touch${IFS}/tmp/CANARY)`id`"q;x'
        store.save(self.conn, 'hostile', {'write_files': [{'path': '/etc/sf-canary', 'content': canary + "'\n"}], 'runcmd': [['sh', '-c', canary]]}, 'ann')
        p = self.saved(incus(cloudinit='hostile'))
        text = changes.script(self.conn, p)
        self.assertNotIn('CANARY', text)
        self.assertNotIn('sf-canary', text)
        self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True).returncode, 0)
        self.assertNotIn('CANARY', changes.ansible(self.conn, p))

    def ansible_cmd(self, p) -> str:
        class Loader(yaml.SafeLoader):
            pass
        Loader.add_constructor('!unsafe', lambda loader, node: loader.construct_scalar(node))
        doc = yaml.load(changes.ansible(self.conn, p), Loader)
        return next(t['ansible.builtin.shell']['cmd'] for play in doc for t in play['tasks'] if 'ansible.builtin.shell' in t)

    def test_the_ansible_task_carries_the_words_and_the_kit(self):
        p = self.saved(templ())
        cmd = self.ansible_cmd(p)
        call = cmd[cmd.rindex('\nt_incus ') + 1:].strip()
        self.assertEqual(shlex.split(call)[1:], self.words(p))
        for fn in ('t_incus', 'wl_incus_rest', 'wl_fw', 'sf_ci_put', 'sf_ci_fill', 'sf_ci_randhash'):
            self.assertRegex(cmd, rf'(?m)^{fn}\(\) \{{', fn)
        self.assertEqual(subprocess.run(['bash', '-n'], input=cmd, text=True).returncode, 0)

    def test_the_ansible_task_without_a_template_is_as_before(self):
        p = self.saved(incus())
        cmd = self.ansible_cmd(p)
        self.assertEqual(cmd, wl.ANSIBLE_HEAD + wl.BASH + '\nt_incus ' + ' '.join(shlex.quote(w) for w in self.words(p)) + '\n')

    def test_the_largest_template_gives_an_ansible_command_under_120_kib(self):
        """Ansible runs the task as bash -c CMD, one argv string, which the kernel caps at 128 KiB (MAX_ARG_STRLEN)."""
        net = {'mode': 'static', 'interfaces': [{'match': f'eth{i}', 'addresses': [f'10.0.{i}.2/24'], 'gateway4': f'10.0.{i}.1',
                                                 'dns': ['10.0.0.53'] * 3, 'search': ['example.org'] * 6} for i in range(4)]}
        body = {'runcmd': [[f'c{i}'] + ['a'] * 63 for i in range(32)], 'bootcmd': [[f'b{i}'] + ['a'] * 63 for i in range(32)],
                'packages': [f'p{i}' for i in range(200)], 'network': net, 'write_files': []}
        size = 16 * 1024
        while True:     # files until the rendered files are as large as the limit allows
            trial = {**body, 'write_files': body['write_files'] + [{'path': f'/etc/f{len(body["write_files"])}', 'content': 'x' * size}]}
            try:
                cloudinit.render(cloudinit.check(trial)[0], {'name': 'c1'}, 'incus')
                body = trial
            except ValueError:
                if size < 64:
                    break
                size //= 2
        r = cloudinit.render(cloudinit.check(body)[0], {'name': 'c1'}, 'incus')
        self.assertGreater(len(r.files['user-data']) + len(r.files['network-config']), cloudinit.MAX_RENDERED - 128)
        store.save(self.conn, 'largest', body, 'ann')
        cmd = self.ansible_cmd(self.saved(incus(cloudinit='largest')))
        self.assertLess(len(cmd.encode()), 120 * 1024)


class Check(Base):
    def test_what_the_check_says_of_a_good_template(self):
        got = self.items(templ())
        self.assertNotIn('crit', [lv for lv, _ in got], got)
        self.assertIn(('ok', 'first boot from web-base v1: 1 user, 1 package, 0 files, fixed address 10.0.4.21/24'), got)
        self.assertIn(('ok', 'images:debian/13/cloud is the cloud variant: it carries cloud-init'), got)
        self.assertIn(('note', 'this step gives c1 no login account: the users of web-base are all its users'), got)
        self.assertTrue(any(lv == 'note' and t.startswith("the instance's cloud-init.user-data replaces a profile's") for lv, t in got), got)
        self.assertFalse([t for _, t in got if 'cloud-init.user-data' in t and 'user.' in t and 'not a label' in t])

    def test_an_image_without_cloud_init_is_a_crit(self):
        for image, want in (('images:debian/13', 'images:debian/13 has no cloud-init (its variant is default): choose images:debian/13/cloud, or no template'),
                            ('', 'images:debian/13 has no cloud-init (its variant is default): choose images:debian/13/cloud, or no template'),
                            ('images:ubuntu/24.04/desktop/amd64', 'images:ubuntu/24.04/desktop/amd64 has no cloud-init (its variant is desktop): choose images:ubuntu/24.04/cloud/amd64, or no template'),
                            ('images:archlinux', 'images:archlinux has no cloud-init (its variant is default): choose images:archlinux/cloud, or no template')):
            with self.subTest(image):
                self.assertIn(('crit', want), self.items(templ(image=image)))
        self.assertNotIn('crit', [lv for lv, _ in self.items(incus(image='images:debian/13'))], 'without a template the image is as before')

    def test_an_image_whose_name_does_not_tell_is_a_note(self):
        for image in ('ubuntu:24.04', 'ubuntu-daily:noble', 'images:alpine/3.20/cloud/arm64'):
            with self.subTest(image):
                self.assertNotIn('crit', [lv for lv, _ in self.items(templ(image=image))])
        got = self.items(templ(image='my-golden'))
        self.assertNotIn('crit', [lv for lv, _ in got])
        self.assertIn(('note', 'the name my-golden does not say whether the image carries cloud-init: the script reads its variant before it makes '
                               'anything, and stops unless it is cloud'), got)

    def test_a_label_cloud_init_reads_stays_refused(self):
        got = self.items(templ(labels='user-data=x'))
        self.assertIn(('crit', 'user.user-data is read by cloud-init on the instance: it is not a label'), got)


class Export(Base):
    """The Terraform export carries an Incus step's template (CT-10b) in the incus_instance's config, as the step's instance config holds
    it, with the export's hash of nothing for each account. Puppet never puts cloud-init text in a command: it says where it is."""

    def test_terraform_carries_it_in_the_instance_config(self):
        from storageforge_index import wlexport
        try:
            import test_workload_export as te
        except ImportError:
            from tests import test_workload_export as te
        saved = self.saved(templ())
        text = wlexport.terraform(saved, conn=self.conn)
        res = {(lab[0], lab[1]): b for kind, lab, b in te.hcl_read(text) if kind == 'resource'}
        config = res[('incus_instance', 'nas_c1')]['attrs']['config']
        ud, net = config['cloud-init.user-data'], config['cloud-init.network-config']
        self.assertNotIn('@@SF:', ud + net)
        r, _ = store.render_step(self.conn, saved['tasks'][0]['params'], 'incus')
        mine, script = yaml.safe_load(ud), yaml.safe_load(r.files['user-data'])
        self.assertRegex(mine['users'][0].pop('hashed_passwd'), CRYPT)
        script['users'][0].pop('hashed_passwd')
        self.assertEqual(mine, script, 'the export and the script give the instance the same document')
        self.assertEqual(net, r.files['network-config'].decode())
        self.assertEqual(config['user.storageforge.managed'], 'true')
        self.assertIn('# the cloud-init template web-base v1, rendered as the step renders it', text)
        self.assertNotIn('not exported yet', text)
        plain = self.saved(incus())
        self.assertNotIn('cloud-init', wlexport.terraform(plain, conn=self.conn))

    def test_puppet_says_where_it_is_and_carries_none_of_it(self):
        from storageforge_index import wlexport
        pp = wlexport.puppet(self.saved(templ()))
        self.assertIn('# web-base v1 is the cloud-init of incus c1: the Bash or Terraform export carries it\n', pp)
        for word in ('nginx', '10.0.4.21', 'cloud-init.user-data', 'not exported yet'):
            self.assertNotIn(word, pp)
        self.assertNotIn('cloud-init', wlexport.puppet(self.saved(incus())))


INCUS = r'''
case "$1 $2" in
  "info ") exit 0 ;;
  "config show") [[ -e $FAKE/i-$3 ]] ;;
  "config get") cat "$FAKE/i-$3.$4" 2>/dev/null || true ;;
  "config set") k=${4%%=*}; echo "${4#*=}" >"$FAKE/i-$3.$k" ;;
  "config device") case $3 in get) [[ -e $FAKE/dev-$4-$5 ]] ;; add) touch "$FAKE/dev-$4-$5" ;; esac ;;
  "profile show") [[ $3 == default || $3 == ci ]] ;;
  "profile device") echo "root" ;;
  "profile get") cat "$FAKE/profile-$3-$4" 2>/dev/null || true ;;
  "storage show") : ;;
  "network show") : ;;
  "image info") [[ -e $FAKE/noimage ]] && exit 1; echo "Fingerprint: 0123abcd"; echo "Properties:"; [[ -e $FAKE/variant ]] && echo "    variant: $(cat "$FAKE/variant")"; echo "Aliases:" ;;
  "init "*) in=$(cat); [[ -n $in ]] && printf "%s\n" "$in" >"$FAKE/stdin-$3"; touch "$FAKE/i-$3"; echo true >"$FAKE/i-$3.user.storageforge.managed" ;;
  "list "*) echo RUNNING ;;
esac'''


class Bash(Base):
    """t_incus with an instance config, against a stand-in incus: what reaches incus init, and what the report says."""

    def setUp(self):
        super().setUp()
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.bin, self.fake, self.tmpdir = self.d / 'bin', self.d / 'fake', self.d / 'tmp'
        for p in (self.bin, self.fake, self.tmpdir):
            p.mkdir()
        tw.stub(self.bin, 'incus', INCUS)
        (self.fake / 'fw').write_text(tw.FW)
        (self.fake / 'fw').chmod(0o755)
        self.task = self.saved(templ(profiles='default,ci'))['tasks'][0]

    def run_fn(self, apply, words):
        script = tw.HARNESS + f'APPLY={int(apply)}\n' + wl.BASH + cloudinit.BASH + '\nt_incus ' + ' '.join(shlex.quote(w) for w in words) + '\nexit $((PROBLEMS > 0))\n'
        return subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              env={**os.environ, 'PATH': f'{self.bin}:{os.environ["PATH"]}', 'LOG': str(self.d / 'log'), 'FAKE': str(self.fake),
                                   'TMPDIR': str(self.tmpdir)})

    def words(self, task=None):
        task = task or self.task
        return changes.words_of(task['params'], wl.INCUS_ARGS) + wl._incus_extra(self.conn, task)

    def log(self):
        return (self.d / 'log').read_text() if (self.d / 'log').exists() else ''

    def test_the_report_reads_the_variant_and_the_profiles_and_makes_nothing(self):
        (self.fake / 'variant').write_text('cloud')
        (self.fake / 'profile-ci-cloud-init.user-data').write_text('#cloud-config\npackages: [vim]\n')
        (self.fake / 'profile-ci-cloud-init.network-config').write_text('version: 2\n')
        out = self.run_fn(False, self.words())
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('info: profile ci has a cloud-init.user-data of its own: the one of web-base v1 replaces it whole for c1', out.stdout)
        self.assertIn('info: profile ci has a cloud-init.network-config of its own: the one of web-base v1 replaces it whole for c1', out.stdout)
        self.assertNotIn('profile default has', out.stdout)
        self.assertIn('info: images:debian/13/cloud is the cloud variant: it carries cloud-init', out.stdout)
        self.assertIn('info: cloud-init: user-data and network-config from the template web-base v1', out.stdout)
        self.assertIn('would: create Incus container c1', out.stdout)
        self.assertNotIn('incus init', self.log())

    def test_the_report_gives_the_sums_of_the_two_files_and_the_host_cloud_init_reads_them(self):
        """CT-12's host half: the instance config is read as its user-data and network-config, each summed and given to the host's
        cloud-init schema, an info line that never stops the step."""
        import hashlib
        import test_cloudinit
        (self.fake / 'variant').write_text('cloud')
        (self.d / 'cilog').mkdir()
        tw.stub(self.bin, 'cloud-init', test_cloudinit.FAKE_CLOUD_INIT.split('\n', 1)[1].replace('$CILOG', shlex.quote(str(self.d / 'cilog'))))
        (self.d / 'cilog' / 'fail-cloud-config').touch()
        words = self.words()
        conf = yaml.safe_load(base64.b64decode(words[len(wl.INCUS_ARGS) + 1]))['config']
        out = self.run_fn(False, words)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        for f in ('user-data', 'network-config'):
            self.assertIn(f'info: {f}: sha256 {hashlib.sha256(conf["cloud-init." + f].encode()).hexdigest()}, as the controller rendered it', out.stdout)
        self.assertIn('info: user-data: the cloud-init of this host (24.4-0ubuntu1) says: Invalid cloud-config user-data;', out.stdout)
        self.assertIn('info: network-config: the cloud-init of this host (24.4-0ubuntu1) reads it without an error', out.stdout)
        self.assertIn('would: create Incus container c1', out.stdout)
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_apply_gives_incus_init_the_filled_config_on_its_standard_input(self):
        (self.fake / 'variant').write_text('cloud')
        out = self.run_fn(True, self.words())
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        init = next(line for line in self.log().splitlines() if line.startswith('incus init'))
        self.assertNotIn('cloud-init', init, 'nothing of the template on the command line')
        self.assertNotIn('deploy', init)
        info = next(line for line in out.stdout.splitlines() if line.startswith('info: incus init'))
        self.assertNotIn('cloud-init', info)
        doc = yaml.safe_load((self.fake / 'stdin-c1').read_text())
        ud = doc['config']['cloud-init.user-data']
        self.assertNotIn('@@SF:', ud)
        self.assertRegex(yaml.safe_load(ud)['users'][0]['hashed_passwd'], CRYPT)
        self.assertEqual(yaml.safe_load(doc['config']['cloud-init.network-config'])['ethernets']['if0']['addresses'], ['10.0.4.21/24'])
        self.assertEqual(list(self.tmpdir.iterdir()), [], 'the decoded config is removed')
        self.assertIn('c1 is made and runs', out.stdout)

    def test_an_image_of_another_variant_or_unread_is_a_conflict_before_anything_is_made(self):
        (self.fake / 'variant').write_text('default')
        out = self.run_fn(True, self.words())
        self.assertIn('conflict: images:debian/13/cloud has no cloud-init (its variant is default): choose its cloud variant, or no template', out.stdout)
        self.assertNotIn('incus init', self.log())
        (self.fake / 'noimage').touch()
        out = self.run_fn(True, self.words())
        self.assertIn('conflict: could not read the image images:debian/13/cloud, so whether it carries cloud-init is not known: nothing was made', out.stdout)
        self.assertNotIn('incus init', self.log())

    def test_an_image_that_names_no_variant_is_taken_to_carry_it(self):
        out = self.run_fn(True, self.words())
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('info: images:debian/13/cloud names no variant: it is taken to carry cloud-init, as the ubuntu: images do', out.stdout)
        self.assertTrue((self.fake / 'stdin-c1').exists())

    def test_without_a_template_nothing_is_read_or_given(self):
        task = self.saved(incus(image='images:debian/13', profiles='ci'))['tasks'][0]
        (self.fake / 'profile-ci-cloud-init.user-data').write_text('#cloud-config\n')
        out = self.run_fn(True, self.words(task))
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertNotIn('profile get', self.log())
        self.assertNotIn('cloud-init', out.stdout)
        self.assertFalse((self.fake / 'stdin-c1').exists())

    def test_an_existing_instance_is_left_as_it_is(self):
        (self.fake / 'variant').write_text('cloud')
        self.assertEqual(self.run_fn(True, self.words()).returncode, 0)
        out = self.run_fn(True, self.words())
        self.assertIn('info: c1 exists: the cloud-init of web-base v1 applies only when an instance is made, so it is left as it is', out.stdout)
        self.assertEqual(self.log().count('incus init'), 1)

    def test_a_config_that_is_not_base64_is_a_conflict_and_leaves_nothing(self):
        (self.fake / 'variant').write_text('cloud')
        words = self.words()
        words[len(wl.INCUS_ARGS) + 1] = 'not base64!'
        out = self.run_fn(True, words)
        self.assertIn('conflict: the cloud-init the controller rendered for this step is not base64', out.stdout)
        self.assertNotIn('incus init', self.log())
        self.assertEqual(list(self.tmpdir.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
