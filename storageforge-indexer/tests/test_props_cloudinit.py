"""A cloud-init template's text is data (cloudinit.py, CT-03): any note, full name, file, command word or extra block is refused with a
ValueError that says why, or rendered into user-data that YAML reads back to exactly what was written, with no marker of StorageForge's
in it that the template did not get from the renderer."""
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
