"""SF Edge's signed bundles: what a node refuses before it writes a byte, and how it applies one, keeping the old files when the
check or the reload fails."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import tempfile
import unittest
from pathlib import Path

from storageforge_edge import bundles, keys
from storageforge_edge import node as edgenode

from edgefake import PY

CHECK_NGINX_CONF = [PY, '-c', 'import os, sys; sys.exit(0 if open(os.path.join(sys.argv[1], "nginx.conf")).read().startswith("events") else 3)',
                    '{staging}']


class Refused(unittest.TestCase):
    """bundles.verify, as the node calls it, against the controller key it pinned."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = keys.generate(Path(self.tmp.name) / 'ctl')
        self.other = keys.generate(Path(self.tmp.name) / 'other')
        self.m = bundles.manifest('exit1', 5, 1_800_000_000, [('nginx.conf', 0o644, 'events {}\n')], ['nginx', '-t'], None)
        self.bundle = bundles.sign(self.key, self.m)

    def refused(self, bundle, why, node='exit1', last=4):
        with self.assertRaisesRegex(bundles.BundleError, why):
            bundles.verify(bundle, self.key.public, node, last)

    def test_a_good_bundle_is_taken(self):
        self.assertEqual(bundles.verify(self.bundle, self.key.public, 'exit1', 4), self.m)

    def test_a_bad_ed25519_half_is_refused(self):
        forged = self.other.sign(keys.NS_BUNDLE, keys.canonical(self.m))
        self.refused({**self.bundle, 'signature': {**self.bundle['signature'], 'ed25519': forged['ed25519']}}, 'Ed25519')

    def test_a_bad_ml_dsa_half_is_refused(self):
        forged = self.other.sign(keys.NS_BUNDLE, keys.canonical(self.m))
        self.refused({**self.bundle, 'signature': {**self.bundle['signature'], 'mldsa87': forged['mldsa87']}}, 'ML-DSA-87')

    def test_a_missing_half_is_refused(self):
        for half in ('ed25519', 'mldsa87'):
            sig = dict(self.bundle['signature'])
            del sig[half]
            self.refused({**self.bundle, 'signature': sig}, 'two halves')

    def test_a_bundle_signed_by_another_controller_is_refused(self):
        self.refused(bundles.sign(self.other, self.m), 'does not verify')

    def test_a_changed_manifest_is_refused(self):
        changed = {**self.m, 'check': None}
        self.refused({**self.bundle, 'manifest': changed}, 'does not verify')

    def test_an_older_or_equal_serial_is_refused(self):
        self.refused(self.bundle, 'not newer than 5', last=5)
        self.refused(self.bundle, 'not newer than 9', last=9)

    def test_a_bundle_for_another_node_is_refused(self):
        self.refused(self.bundle, 'for exit1, not exit2', node='exit2')

    def test_a_path_that_leaves_the_root_is_refused_even_when_signed(self):
        for path in ('../etc/passwd', '/etc/passwd', 'a/../../b', 'a//b', './a', '.hidden', 'a/.staging-1', 'a\\..\\b', '-rf'):
            m = {**self.m, 'files': [{**self.m['files'][0], 'path': path}]}
            self.refused({'manifest': m, 'signature': self.key.sign(keys.NS_BUNDLE, keys.canonical(m))},
                         r'is absolute|empty, \. or \.\. part|a part is letters')

    def test_paths_that_clash_or_content_that_does_not_match_its_hash_are_refused(self):
        f = self.m['files'][0]
        for files, why in (([f, f], 'same path twice'),
                           ([{**f, 'path': 'a'}, {**f, 'path': 'a/b'}], 'needs a folder'),
                           ([{**f, 'content': 'other'}], 'does not match'),
                           ([{**f, 'mode': 0o4755}], 'mode'),
                           ([{**f, 'mode': 0o666}], 'mode')):
            m = {**self.m, 'files': files}
            self.refused({'manifest': m, 'signature': self.key.sign(keys.NS_BUNDLE, keys.canonical(m))}, why)

    def test_a_command_is_a_list_of_words_not_a_shell_line(self):
        for check in ('nginx -t', [], ['a\x00b']):
            m = {**self.m, 'check': check}
            self.refused({'manifest': m, 'signature': self.key.sign(keys.NS_BUNDLE, keys.canonical(m))}, 'check command')


class Applied(unittest.TestCase):
    """apply_bundle under a temporary root, with real commands run without a shell."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'root'

    def apply(self, serial, text, check=None, reload=None, files=None):
        m = bundles.manifest('exit1', serial, 1_800_000_000, files or [('nginx.conf', 0o640, text), ('sites/a.conf', 0o644, 'server {}\n')],
                             check, reload)
        return edgenode.apply_bundle(self.root, m)

    def current(self, name='nginx.conf'):
        return (self.root / 'current' / name).read_text()

    def test_a_bundle_whose_check_passes_is_swapped_in_and_the_previous_set_kept(self):
        self.assertTrue(self.apply(1, 'events { one }\n', CHECK_NGINX_CONF)['ok'])
        rep = self.apply(2, 'events { two }\n', CHECK_NGINX_CONF)
        self.assertTrue(rep['ok'], rep)
        self.assertEqual(self.current(), 'events { two }\n')
        self.assertEqual(os.readlink(self.root / 'current'), 'sets/2')
        self.assertEqual((self.root / 'previous' / 'nginx.conf').read_text(), 'events { one }\n')
        self.assertEqual(oct((self.root / 'current' / 'nginx.conf').stat().st_mode & 0o777), oct(0o640))
        self.assertEqual(self.current('sites/a.conf'), 'server {}\n')

    def test_a_bundle_whose_check_fails_leaves_the_old_files_in_place(self):
        self.apply(1, 'events { one }\n', CHECK_NGINX_CONF)
        rep = self.apply(2, 'broken {\n', CHECK_NGINX_CONF)
        self.assertFalse(rep['ok'])
        self.assertIn('exit 3', rep['reason'])
        self.assertIn('old files are kept', rep['reason'])
        self.assertEqual(self.current(), 'events { one }\n')
        self.assertEqual(sorted(p.name for p in (self.root / 'sets').iterdir()), ['1'], 'nothing of the failed bundle is left')

    def test_a_check_that_is_not_there_fails_the_bundle(self):
        rep = self.apply(1, 'events {}\n', ['/nonexistent/nginx', '-t'])
        self.assertFalse(rep['ok'])
        self.assertFalse((self.root / 'current').exists())

    def test_a_reload_that_fails_puts_the_previous_set_back(self):
        self.apply(1, 'events { one }\n')
        rep = self.apply(2, 'events { two }\n', None, [PY, '-c', 'import sys; sys.exit(1)'])
        self.assertFalse(rep['ok'])
        self.assertIn('previous set is back', rep['reason'])
        self.assertEqual(self.current(), 'events { one }\n')

    def test_a_sets_folder_that_is_a_symlink_is_never_written_through(self):
        outside = Path(self.tmp.name) / 'outside'
        outside.mkdir()
        self.root.mkdir()
        (self.root / 'sets').symlink_to(outside)
        rep = self.apply(1, 'events {}\n')
        self.assertFalse(rep['ok'])
        self.assertIn('symlink', rep['reason'])
        self.assertEqual(list(outside.iterdir()), [])

    def test_a_current_that_is_not_a_symlink_is_left_alone(self):
        (self.root / 'current').mkdir(parents=True)
        (self.root / 'current' / 'mine').write_text('kept')
        rep = self.apply(1, 'events {}\n')
        self.assertFalse(rep['ok'])
        self.assertIn('not a symlink', rep['reason'])
        self.assertEqual((self.root / 'current' / 'mine').read_text(), 'kept')

    def test_only_two_sets_are_kept(self):
        for serial in (1, 2, 3, 4):
            self.assertTrue(self.apply(serial, f'events {{ {serial} }}\n')['ok'])
        self.assertEqual(sorted(p.name for p in (self.root / 'sets').iterdir()), ['3', '4'])


if __name__ == '__main__':
    unittest.main()
