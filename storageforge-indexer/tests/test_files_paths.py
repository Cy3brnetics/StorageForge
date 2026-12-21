"""SF Files: paths are bytes, refused rather than repaired, and a name that is not UTF-8 survives every hop."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import unittest

from storageforge_files import paths


class Paths(unittest.TestCase):
    def test_bad_paths_are_refused_not_repaired(self):
        for bad in (b'', b'srv', b'./srv', b'/srv/../etc', b'/srv/./x', b'/..', b'/a\0b', b'/' + b'a' * 4096, b'/' + b'x' * 256):
            with self.assertRaises(paths.PathError, msg=bad):
                paths.check(bad)
        self.assertEqual(paths.check(b'//srv///media/'), b'/srv/media')
        self.assertEqual(paths.check(b'/'), b'/')

    def test_names_are_one_entry(self):
        for bad in (b'', b'.', b'..', b'a/b', b'a\0', b'x' * 256):
            with self.assertRaises(paths.PathError, msg=bad):
                paths.check_name(bad)

    def test_base64_round_trip_and_refusals(self):
        odd = b'/srv/caf\xe9 \xff\n\x1b[31m'
        self.assertEqual(paths.unb64(paths.b64(odd)), odd)
        for bad in ('', '!!!', paths.b64(b'relative'), paths.b64(b'/a/../b'), None, 7):
            with self.assertRaises(paths.PathError, msg=bad):
                paths.unb64(bad)

    def test_the_display_form_escapes_what_is_not_text(self):
        self.assertEqual(paths.display(b'/caf\xe9'), '/caf\\xe9')
        self.assertEqual(paths.display(b'/a\n\x1b'), '/a\\x0a\\x1b')
        self.assertEqual(paths.display('/café'.encode()), '/café')

    def test_the_index_text_form_is_the_same_bytes(self):
        raw = b'/srv/\xff\xfe-caf\xc3\xa9'
        text = paths.to_index(raw)
        self.assertEqual(text, '/srv/\\xff\\xfe-café')                # as a scan writes it (stream.decode)
        self.assertEqual(paths.of_index(text), raw)
        self.assertEqual(paths.of_index(os.fsdecode(raw)), raw)           # surrogate escapes too
        self.assertEqual(paths.of_index('/srv/a\\x41'), b'/srv/a\\x41')   # below 0x80 is never an escape

    def test_under_is_by_whole_components(self):
        self.assertTrue(paths.under(b'/srv/media/a', b'/srv/media'))
        self.assertTrue(paths.under(b'/srv/media', b'/srv/media'))
        self.assertFalse(paths.under(b'/srv/media-old', b'/srv/media'))
        self.assertTrue(paths.under(b'/anything', b'/'))
        self.assertEqual(paths.join(b'/', b'srv'), b'/srv')
        self.assertEqual(paths.parent(b'/srv'), b'/')
        with self.assertRaises(paths.PathError):
            paths.join(b'/srv', b'../etc')


if __name__ == '__main__':
    unittest.main()
