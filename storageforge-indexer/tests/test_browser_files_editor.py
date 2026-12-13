"""SF Files' editor in Chromium (Playwright): a text file opened, edited through the hidden textarea (typing, a multi-cursor edit, undo),
its diff shown, and saved through the guarded write path to the host (a stand-in). Heavy; skips without Playwright (CI has it)."""
import threading
import unittest

from werkzeug.serving import make_server

from storageforge_files import paths

from filesfake import Files, allow

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

T = 1_700_000_000


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserFilesEditor(unittest.TestCase):
    def setUp(self):
        self.f = Files(index_folders={'nas': {'/srv': [{'name': 'notes.txt', 'type': 'file', 'size': 12, 'mtime': T}]}},
                       hosts={'nas': {'/srv': ('dir', 0, T, None), '/srv/notes.txt': ('file', None, T, b'one\ntwo\nthree\n')}},
                       rules=[allow(ops=('read', 'write'))])
        self.addCleanup(self.f.close)
        self.srv = make_server('127.0.0.1', 0, self.f.app, threaded=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.pw = sync_playwright().start()
        self.addCleanup(self.pw.stop)
        self.browser = self.pw.chromium.launch()
        self.addCleanup(self.browser.close)
        ctx = self.browser.new_context(extra_http_headers={'Remote-User': 'erin', 'Remote-Groups': 'files-editors'})
        self.page = ctx.new_page()

    def test_list_and_grid_are_mutually_exclusive(self):
        page = self.page
        page.goto(f'http://127.0.0.1:{self.srv.server_port}/#/h/nas/{paths.b64(b"/srv")}')
        page.locator('#entries .open').first.wait_for()
        for mode in ('List', 'Grid', 'List'):
            page.get_by_role('button', name=mode, exact=True).click()
            self.assertEqual(page.locator('#entries').is_visible(), mode == 'List')
            self.assertEqual(page.locator('#grid').is_visible(), mode == 'Grid')
            self.assertEqual(page.get_by_role('button', name='notes.txt').count(), 1)

    def test_type_undo_multi_cursor_and_save_with_the_diff_first(self):
        port = self.srv.server_port
        self.page.goto(f'http://127.0.0.1:{port}/#/h/nas/{paths.b64(b"/srv")}')
        self.page.get_by_role('button', name='notes.txt').click()
        self.page.get_by_role('button', name='Edit').click()
        ta = self.page.locator('textarea.ed-input')
        ta.focus()
        self.page.keyboard.press('Control+End')
        self.page.keyboard.type('four')
        self.page.keyboard.press('Control+z')
        self.page.keyboard.type('4')
        self.page.keyboard.press('Control+Home')
        self.page.keyboard.press('Control+Alt+ArrowDown')            # a second caret on the line below
        self.page.keyboard.type('> ')
        self.page.keyboard.press('Control+s')
        dialog = self.page.locator('dialog[open]')
        self.assertIn('+ > one', dialog.locator('pre.diff').inner_text())
        dialog.get_by_role('button', name='Save').click()
        self.page.wait_for_function('() => !document.querySelector("dialog[open]")')
        self.assertEqual(self.f.transport.files['nas'][b'/srv/notes.txt'][3], b'> one\n> two\nthree\n4')


if __name__ == '__main__':
    unittest.main()
