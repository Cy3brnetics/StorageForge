"""SF Files: one file at a time from its host. Typed by its bytes, served inline only sandboxed, otherwise an attachment; ranges for
seeking; every read of a file's bytes audited by person with no content; StorageForge's search filtered by the person's rules."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import unittest

from storageforge_files import paths, viewers

from filesfake import Files, allow

T = 1_700_000_000
PNG = b'\x89PNG\r\n\x1a\n' + b'\0' * 100
HTML = b'<!doctype html><script>alert(1)</script>'
ODD = b'/srv/caf\xe9.txt'


class OneFile(unittest.TestCase):
    def setUp(self):
        host = {'/srv': ('dir', 0, T, None), '/srv/a.txt': ('file', None, T, b'hello\nworld\n'), '/srv/pic.png': ('file', None, T, PNG),
                '/srv/fake.png': ('file', None, T, HTML), '/srv/page.html': ('file', None, T, HTML), '/srv/link': ('symlink', 0, T, b'/etc'),
                ODD: ('file', None, T, b'odd'), '/srv/doc.pdf': ('file', None, T, b'%PDF-1.7\n<</OpenAction<</S/JavaScript>>>>'), '/srv/video.webm': ('file', None, T, b'\x1aE\xdf\xa3' + bytes(range(256)) * 4)}
        self.f = Files(hosts={'nas': host}, rules=[allow(paths='/srv')])
        self.addCleanup(self.f.close)
        self.b = self.f.browser('alice')

    def url(self, route, path, **kw):
        q = '&'.join(f'{k}={v}' for k, v in kw.items())
        return f'/api/{route}?host=nas&p={paths.b64(path)}' + (f'&{q}' if q else '')

    def test_text_is_read_in_pieces_and_audited_without_its_content(self):
        r = self.b.get(self.url('bytes', b'/srv/a.txt', offset=6, length=5))
        self.assertEqual((r.status_code, r.data, r.headers['X-File-Size']), (200, b'world', '12'))
        self.assertIn('attachment', r.headers['Content-Disposition'])
        self.assertIn('sandbox', r.headers['Content-Security-Policy'])
        entry = self.f.audit()[0]
        self.assertEqual((entry['actor'], entry['action'], entry['subject']), ('authelia:alice', 'file.view', 'nas:/srv/a.txt'))
        self.assertEqual((entry['detail']['offset'], entry['detail']['length'], entry['detail']['size']), (6, 5, 12))
        self.assertNotIn('world', str(entry))

    def test_the_type_is_the_bytes_not_the_name(self):
        st = self.b.get(self.url('stat', b'/srv/pic.png')).get_json()
        self.assertEqual(st['viewer'], {'kind': 'png', 'view': 'image', 'inline': True})
        self.assertEqual(self.b.get(self.url('stat', b'/srv/fake.png')).get_json()['viewer']['kind'], 'html')
        r = self.b.get(self.url('inline', b'/srv/pic.png'))
        self.assertEqual((r.status_code, r.mimetype, r.data), (200, 'image/png', PNG))
        self.assertTrue(r.headers['Content-Security-Policy'].startswith('sandbox'))
        self.assertEqual(r.headers['X-Content-Type-Options'], 'nosniff')
        # HTML from a host is never a page of this origin, whatever it is called
        for p in (b'/srv/fake.png', b'/srv/page.html'):
            self.assertEqual(self.b.get(self.url('inline', p)).status_code, 415, p)

    def test_a_pdf_is_a_download_only_in_phase_one(self):
        st = self.b.get(self.url('stat', b'/srv/doc.pdf')).get_json()
        self.assertEqual((st['viewer']['kind'], st['viewer']['view'], st['viewer']['inline']), ('pdf', 'download', False))
        self.assertEqual(self.b.get(self.url('inline', b'/srv/doc.pdf')).status_code, 415)
        r = self.b.get(self.url('download', b'/srv/doc.pdf'))
        self.assertIn('attachment', r.headers['Content-Disposition'])
        self.assertTrue(r.headers['Content-Security-Policy'].startswith('sandbox'))

    def test_a_range_seeks_without_reading_the_whole_file(self):
        r = self.b.get(self.url('inline', b'/srv/video.webm'), headers={'Range': 'bytes=4-7'})
        self.assertEqual((r.status_code, r.data, r.headers['Content-Range']), (206, bytes([0, 1, 2, 3]), 'bytes 4-7/1028'))
        self.assertEqual(self.f.transport.calls[-1][4:], (4, 4))
        self.assertEqual(self.b.get(self.url('inline', b'/srv/video.webm'), headers={'Range': 'bytes=5000-'}).status_code, 416)

    def test_every_inline_read_is_audited_a_range_too(self):
        r = self.b.get(self.url('inline', b'/srv/pic.png'), headers={'Range': 'bytes=1-'})
        self.assertEqual((r.status_code, len(r.data)), (206, len(PNG) - 1))
        views = [e for e in self.f.audit() if e['action'] == 'file.view']
        self.assertEqual(len(views), 1)
        self.assertEqual((views[0]['detail']['offset'], views[0]['detail']['length']), (1, len(PNG) - 1))

    def test_download_is_an_attachment_named_safely_and_audited(self):
        r = self.b.get(self.url('download', ODD))
        self.assertEqual((r.status_code, r.data), (200, b'odd'))
        self.assertIn("filename*=UTF-8''caf%E9.txt", r.headers['Content-Disposition'])
        self.assertIn('filename="caf_xe9.txt"', r.headers['Content-Disposition'])
        self.assertEqual(self.f.audit()[0]['action'], 'file.download')

    def test_a_download_over_the_limit_is_refused(self):
        from unittest import mock
        from storageforge_files import web
        with mock.patch.object(web, 'DOWNLOAD_MOST', 2):
            self.assertEqual(self.b.get(self.url('download', b'/srv/a.txt')).status_code, 413)
        self.assertLess(web.DOWNLOAD_MOST, 1 << 40)

    def test_a_symlink_is_reported_and_never_followed(self):
        st = self.b.get(self.url('stat', b'/srv/link')).get_json()
        self.assertEqual((st['type'], st['target']), ('symlink', '/etc'))
        self.assertEqual(self.b.get(self.url('download', b'/srv/link')).status_code, 409)

    def test_outside_the_rules_or_the_inventory_or_a_bad_path_is_refused(self):
        self.assertEqual(self.b.get(self.url('bytes', b'/etc/passwd')).status_code, 403)
        self.assertEqual(self.b.get('/api/bytes?host=nas&p=' + paths.b64(b'/srv/../etc/passwd')).status_code, 400)
        self.assertEqual(self.b.get('/api/bytes?host=nas%3Brm&p=Lw').status_code, 400)
        with self.f.conn() as c:
            from storageforge_files import store
            store.remove_host(c, 'nas')
        self.assertEqual(self.b.get(self.url('bytes', b'/srv/a.txt')).status_code, 404)
        self.assertEqual(self.f.transport.calls, [])                 # none of that reached the host

    def test_the_page_serves_every_module_of_the_editor(self):
        import re
        from storageforge_files.web import STATIC
        for js in ('files.js', 'editor/editor.js', 'editor/editview.js'):
            for mod in re.findall(r"from '\./(?:editor/)?([a-z]+\.js)'", (STATIC / js).read_text()):
                url = f'/editor/{mod}'
                self.assertEqual(self.f.browser(None).get(url).status_code, 200, url)

    def test_page_security_headers(self):
        r = self.f.browser(None).get('/')
        csp = r.headers['Content-Security-Policy']
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn('unsafe', csp)
        self.assertEqual(r.headers['X-Frame-Options'], 'DENY')


class Search(unittest.TestCase):
    def setUp(self):
        idx = {'nas': {'/srv/media': [{'name': 'holiday.jpg', 'type': 'file', 'size': 5, 'mtime': T}],
                       '/srv/private': [{'name': 'holiday-plans.txt', 'type': 'file', 'size': 5, 'mtime': T}]},
               'web': {'/var/www': [{'name': 'holiday.html', 'type': 'file', 'size': 5, 'mtime': T}]}}
        self.f = Files(index_folders=idx, hosts={'nas': {}, 'web': {}}, rules=[allow(hosts='nas', paths='/srv/media')])
        self.addCleanup(self.f.close)

    def test_search_is_storageforges_and_shows_only_what_the_rules_allow(self):
        got = self.f.browser('alice').get('/api/search?q=holiday').get_json()
        self.assertEqual([(r['host'], r['path']) for r in got['results']], [('nas', '/srv/media/holiday.jpg')])
        self.assertEqual(got['hidden'], 1)
        asked = [c for c in self.f.index.calls if c[0] == 'search'][-1][1]
        self.assertEqual(asked['host'], ['nas'])           # never asked about a host the person may not read
        self.assertEqual(self.f.transport.calls, [])        # and no host was touched

    def test_a_search_is_narrowed_to_the_one_place_the_person_may_read(self):
        self.f.browser('alice').get('/api/search?q=holiday')
        self.assertEqual([c for c in self.f.index.calls if c[0] == 'search'][-1][1].get('under'), '/srv/media')
        self.f.browser('alice').get('/api/search?q=holiday&under=/srv')
        self.assertEqual([c for c in self.f.index.calls if c[0] == 'search'][-1][1].get('under'), '/srv/media')
        self.f.browser('alice').get('/api/search?q=holiday&under=/srv/media/2024')
        self.assertEqual([c for c in self.f.index.calls if c[0] == 'search'][-1][1].get('under'), '/srv/media/2024')

    def test_a_search_for_nothing_is_refused(self):
        self.assertEqual(self.f.browser('alice').get('/api/search').status_code, 400)


class Detect(unittest.TestCase):
    def test_magic_bytes_and_text(self):
        self.assertEqual(viewers.detect(b'%PDF-1.7', 'x.txt'), 'pdf')
        self.assertEqual(viewers.detect(b'PK\x03\x04rest', 'report.docx'), 'zip')         # answer 9: an Office file is a file
        self.assertEqual(viewers.detect(b'RIFF\0\0\0\0WEBPVP8 ', 'a'), 'webp')
        self.assertEqual(viewers.detect(b'\0\0\0\x18ftypavif', 'a'), 'avif')
        self.assertEqual(viewers.detect('naïve café\n'.encode(), 'a'), 'text')
        self.assertEqual(viewers.detect('ab€'.encode()[:-1], 'a'), 'text')                  # a character cut by the read
        self.assertEqual(viewers.detect(b'<svg xmlns="http://www.w3.org/2000/svg"/>', 'a.svg'), 'svg')
        self.assertEqual(viewers.detect(os.urandom(64) + b'\0', 'a'), 'binary')
        self.assertEqual(viewers.describe('svg')['inline'], False)


if __name__ == '__main__':
    unittest.main()
