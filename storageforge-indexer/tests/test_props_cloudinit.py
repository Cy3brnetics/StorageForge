"""A cloud-init template's text is data (cloudinit.py, CT-03): any note, full name, file, command word or extra block is refused with a
ValueError that says why, or rendered into user-data that YAML reads back to exactly what was written, with no marker of StorageForge's
in it that the template did not get from the renderer."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import re
import unittest

import yaml

from props import HAVE, example, given, st
from storageforge_index import cloudinit as ci
from storageforge_index import cloudinit_extra

PIECES = ['"', "'", '\\', '$(id)', '`id`', '\n', '\r', '\t', '&', '@@SF:', '@@ref ', '${HOME}', '%{x}', '{name}', '{x}', '\0', ': ', '- ',
          '#', '*a', '&a', '!!', '<<', 'yes', 'on', '0644', '\x7f', '\x85', '\u2028', '\u2029', '\ufffe', 'ë', '\U0001F600', ' ', 'x']
hostile = st.lists(st.sampled_from(PIECES), max_size=8).map(''.join) | st.text(max_size=40)
VM = {'name': 'web-01', 'user': 'admin', 'ssh_key': 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtleWtleWtleWtleQ me', 'sudo': 'nopasswd',
      'image': 'debian13', 'guest_agent': True}


def read(r) -> dict:
    head, _, rest = r.files['user-data'].decode().partition('\n')
    assert head == '#cloud-config'
    return yaml.safe_load(rest)


@unittest.skipUnless(HAVE, 'needs hypothesis (pip install hypothesis; CI has it)')
class TextIsData(unittest.TestCase):
    @given(hostile, hostile, hostile, st.lists(hostile, min_size=1, max_size=4))
    @example('@@SF:stamp@@', 'a', 'b', ['echo'])
    @example('x', 'Zoë\x7f', '"; rm -rf / #\n', ['sh', '-c', '$(id) `id` ${HOME} & {name}'])
    def test_fields_are_refused_or_read_back_as_written(self, note, gecos, content, words):
        body = {'note': note, 'users': [{'name': 'deploy', 'gecos': gecos}], 'write_files': [{'path': '/etc/sf-x', 'content': content}],
                'runcmd': [words]}
        try:
            b, _ = ci.check(body)
            r = ci.render(b, VM, 'vm-create')
        except ValueError:
            return
        d = read(r)
        self.assertEqual(d['users'][1].get('gecos', ''), gecos)
        self.assertEqual(d['write_files'][0]['content'], content.replace('{name}', 'web-01'))
        self.assertEqual(d['runcmd'][-1], words, 'a command is never filled')
        self.assertEqual(r.slots, ['randhash:admin', 'randhash:deploy', 'stamp'], 'no marker comes from the template')

    @given(hostile, hostile)
    @example('final_message', '"@@SF:b64:x@@"')
    @example('rsyslog', '&a [1]')
    def test_an_extra_block_is_refused_or_kept_as_written(self, key, value):
        text = f'{key}: {value}\n'
        try:
            doc, _ = cloudinit_extra.load(text)
            b, _ = ci.check({'extra': text})
            r = ci.render(b, VM, 'vm-create')
        except ValueError:
            return
        d = read(r)
        for k, v in doc.items():
            self.assertEqual(d[k], v)
        self.assertEqual(r.slots, ['randhash:admin', 'stamp'])

    @given(hostile, st.lists(hostile, min_size=1, max_size=4))
    @example('${HOME} %{if x} "@@ref libvirt_volume.x.id" `id`\n', ['sh', '-c', '$(id); echo ${HOME} %{x}'])
    def test_the_exports_keep_template_text_as_data(self, content, words):
        """CT-10b: in the Terraform export a template's text reads back from its HCL string as rendered, ${ and %{ stay escaped, and
        nothing is a reference. In the Puppet export it is the content of the vm-create seed's files and nothing else: every other
        resource, each exec command among them, is the one the plan exports without a template."""
        from unittest import mock
        import test_workload_export as te
        from storageforge_index import cloudinit_store, wlexport
        body = {'packages': ['sf-marker-pkg'], 'write_files': [{'path': '/etc/sf-x', 'content': content}], 'runcmd': [words]}
        try:
            b, _ = ci.check(body)
            ci.render(b, VM, 'vm-create')
        except ValueError:
            return
        pin = 'web-base@1:' + 'a' * 64
        vm = {k: v for k, v in VM.items() if k != 'guest_agent'}
        steps = [{'type': 'vm-create', 'host': 'kvm', 'params': {**vm, 'cloudinit': pin}},
                 {'type': 'incus', 'host': 'nas', 'params': {'name': 'c1', 'image': 'images:debian/13/cloud', 'cloudinit': pin}},
                 {'type': 'pve-vm', 'host': 'pve', 'params': {'vmid': '106', 'name': 'app-01', 'source': 'image', 'image': 'debian13',
                                                             'storage': 'local-lvm', 'ssh_key': VM['ssh_key'], 'cloudinit': pin}}]
        plan = {'id': 1, 'name': 'p', 'tasks': steps}
        plain = {**plan, 'tasks': [{**t, 'params': {**t['params'], 'cloudinit': ''}} for t in steps]}
        with mock.patch.object(cloudinit_store, 'resolve', return_value={'name': 'web-base', 'version': 1, 'body': b, 'keys': {}}), \
                mock.patch.object(ci, 'export_key', return_value=b'k'), \
                mock.patch.object(wlexport, '_snippet_storage', return_value='local'):      # the node's reading, which conn stands in for
            hcl = wlexport.terraform(plan, conn=object())
            pp, pp_plain = wlexport.puppet(plan), wlexport.puppet(plain)
        self.assertNotIn('cannot be exported', hcl)
        self.assertIsNone(re.search(r'(?<!\$)\$\{|(?<!%)%\{', hcl.replace('$${', '').replace('%%{', '')), 'every ${ and %{ is escaped')
        docs = []
        for _, _, body_ in te.hcl_read(hcl):
            attrs = body_['attrs']
            docs += [(attrs[k], n) for k, n in (('user_data', 'web-01'), ('kvm_web_01_user_data', 'web-01'), ('pve_app_01_user_data', 'app-01')) if k in attrs]
            docs += [(v, 'c1') for k, v in attrs.get('config', {}).items() if k == 'cloud-init.user-data']
        self.assertEqual(len(docs), 3, hcl)
        for d, name in docs:
            got = yaml.safe_load(d)
            self.assertEqual(got['write_files'][0]['content'], content.replace('{name}', name))
            self.assertEqual(got['runcmd'][-1], words)
        self.assertIn('# web-base v1 is the cloud-init of incus c1: the Bash or Terraform export carries it\n', pp)
        mine, plain_ = te.puppet_read(pp), te.puppet_read(pp_plain)
        self.assertEqual(list(mine), list(plain_))
        seed = ('file', '/var/lib/libvirt/images/web-01-seed/user-data')
        seeds = []
        for node in mine:
            self.assertEqual([r for r in mine[node] if r[:2] != seed], [r for r in plain_[node] if r[:2] != seed], 'no other resource carries it')
            seeds += [r[2] for r in mine[node] if r[:2] == seed]
        self.assertEqual([(a['ensure'], a['mode']) for a in seeds], [('file', '0600')])
        got = yaml.safe_load(seeds[0]['content'])
        self.assertEqual(got['write_files'][0]['content'], content.replace('{name}', 'web-01'))
        self.assertEqual(got['runcmd'][-1], words)

    @given(st.dictionaries(st.from_regex(r'[a-z][a-z0-9_]{0,31}', fullmatch=True), hostile, max_size=20))
    @example({'motd': 'a&b=c%20/d'})
    def test_a_step_s_values_read_back_as_written(self, values):
        """cloudinit_values (CT-05): any parameter values are encoded into the field's form, or are too long for it, and read back."""
        try:
            text = ci.encode_values(values)
        except UnicodeEncodeError:      # a lone surrogate is not text a request can carry
            return
        if not values or len(text) > 4000:
            return
        self.assertRegex(text, ci.VALUES_RE)
        self.assertEqual(ci.decode_values(text), values)


if __name__ == '__main__':
    unittest.main()
