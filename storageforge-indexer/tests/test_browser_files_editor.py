"""SF Files' editor in Chromium (Playwright): a text file opened, edited through the hidden textarea (typing, a multi-cursor edit, undo),
its diff shown, and saved through the guarded write path to the host (a stand-in). Heavy; skips without Playwright (CI has it)."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import threading
import unittest

from werkzeug.serving import make_server

from storageforge_files import paths

from filesfake import PROOF, Files, allow

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

T = 1_700_000_000


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class BrowserFilesEditor(unittest.TestCase):
    def setUp(self):
        contents = {'nas': b'one\ntwo\nthree\n', 'backup': b'another copy\n'}
        folders = {host: {'/': [{'name': 'srv', 'type': 'dir', 'mtime': T}],
                          '/srv': [{'name': 'notes.txt', 'type': 'file', 'size': len(data), 'mtime': T}]}
                   for host, data in contents.items()}
        hosts = {host: {'/srv': ('dir', 0, T, None), '/srv/notes.txt': ('file', None, T, data)} for host, data in contents.items()}
        self.f = Files(index_folders=folders, hosts=hosts, rules=[allow(ops=('read', 'write'))])
        self.addCleanup(self.f.close)
        self.srv = make_server('127.0.0.1', 0, self.f.app, threaded=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.pw = sync_playwright().start()
        self.addCleanup(self.pw.stop)
        self.browser = self.pw.chromium.launch()
        self.addCleanup(self.browser.close)
        ctx = self.browser.new_context(extra_http_headers={**PROOF, 'Remote-User': 'erin', 'Remote-Groups': 'files-editors'})
        self.page = ctx.new_page()
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on('pageerror', lambda error: self.errors.append(str(error)))
        self.addCleanup(self.assertEqual, self.errors, [])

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

    def folder(self, host='nas'):
        self.page.goto(f'http://127.0.0.1:{self.srv.server_port}/#/h/{host}/{paths.b64(b"/srv")}')
        self.page.locator('#crumbs').get_by_text(f'{host}:').wait_for()

    def edit(self, text):
        self.page.get_by_role('button', name='Edit', exact=True).click()
        self.page.keyboard.press('Control+End')
        self.page.keyboard.type(text)

    def test_dirty_tabs_across_hosts_search_split_merge_and_save(self):
        page = self.page
        self.folder()
        page.locator('#entries .open').click()
        self.edit('local')
        page.locator('#q').fill('notes')
        page.locator('#q').press('Enter')
        page.get_by_role('button', name='backup:/srv/notes.txt').click()
        self.edit('remote')
        self.assertTrue(page.evaluate('!window.dispatchEvent(new Event("beforeunload", {cancelable:true}))'))
        page.keyboard.press('Escape')
        page.keyboard.press('ArrowLeft')
        nas = page.get_by_role('tab', name='nas:/srv/notes.txt, unsaved changes')
        self.assertEqual(nas.get_attribute('aria-selected'), 'true')
        page.once('dialog', lambda d: d.dismiss())
        page.keyboard.press('Delete')
        self.assertEqual(page.get_by_role('tab').count(), 2)
        page.get_by_role('button', name='Side by side').click()
        panels = page.get_by_role('tabpanel')
        self.assertEqual(panels.count(), 2)
        self.assertGreater(panels.nth(1).bounding_box()['x'], panels.nth(0).bounding_box()['x'])
        page.keyboard.press('F6')
        self.assertIn('backup:', page.locator(':focus').inner_text())
        page.get_by_role('button', name='Stacked').click()
        self.assertGreater(panels.nth(1).bounding_box()['y'], panels.nth(0).bounding_box()['y'])
        page.get_by_role('button', name='Single').click()
        page.get_by_role('tab', name='nas:/srv/notes.txt').click()
        self.folder('backup')  # navigate away, then reopen the same backup file from the listing
        page.locator('#entries .open').click()
        self.assertEqual(page.get_by_role('tab').count(), 2)
        nas.click()
        page.get_by_role('button', name='Side by side').click()
        self.assertEqual(panels.count(), 2)
        page.get_by_role('tabpanel', name='nas:/srv/notes.txt').locator('textarea').focus()
        page.keyboard.press('Control+s')
        dialog = page.get_by_role('dialog')
        self.assertIn('nas:/srv/notes.txt', dialog.locator('h2').inner_text())
        self.assertIn('+ local', dialog.locator('pre').inner_text())
        dialog.get_by_role('button', name='Save').click()
        dialog.wait_for(state='hidden')
        self.assertEqual(self.f.transport.files['nas'][b'/srv/notes.txt'][3], b'one\ntwo\nthree\nlocal')
        self.assertEqual(self.f.transport.files['backup'][b'/srv/notes.txt'][3], b'another copy\n')
        self.assertEqual(page.get_by_role('tab', name='backup:/srv/notes.txt, unsaved changes').count(), 1)
        page.get_by_role('tab', name='backup:/srv/notes.txt').click()
        page.once('dialog', lambda d: d.accept())
        page.keyboard.press('Delete')
        self.assertFalse(page.evaluate('!window.dispatchEvent(new Event("beforeunload", {cancelable:true}))'))

    def test_expanding_the_tree_only_reads_one_index_level(self):
        page = self.page
        self.folder()
        page.get_by_role('button', name='Subfolders of backup').click()
        branch = page.locator('#hosts > li').filter(has_text='backup')
        child = branch.get_by_role('button', name='srv', exact=True)
        child.wait_for()
        page.wait_for_function('() => document.querySelector("#status").textContent.includes("Checked on nas")')
        self.assertEqual([x for x in self.f.index.calls if x[:2] == ('listing', 'backup')], [('listing', 'backup', '/')])
        self.assertEqual([x[:3] for x in self.f.transport.calls], [('list', 'nas', b'/srv')])
        child.click()
        page.wait_for_function('() => document.querySelector("#status").textContent.includes("Checked on backup")')
        self.assertEqual(child.get_attribute('aria-current'), 'page')
        self.assertEqual([x[:3] for x in self.f.transport.calls][-1], ('list', 'backup', b'/srv'))
        page.set_viewport_size({'width': 375, 'height': 720})
        page.locator('#entries .open').click()
        self.edit('mobile')
        self.assertTrue(page.evaluate('document.documentElement.scrollWidth <= innerWidth'))

    def test_viewers_keep_their_own_controls_and_download_target(self):
        page = self.page
        for name, data in [('manual.pdf', b'%PDF-1.7'), ('binary.dat', bytes(range(100)))]:
            self.f.index.folders['nas']['/srv'].append({'name': name, 'type': 'file', 'size': len(data), 'mtime': T})
            self.f.transport.files['nas'][b'/srv/' + name.encode()] = ('file', None, T, data)
        self.folder()
        page.get_by_role('button', name='notes.txt').click()
        page.get_by_role('button', name='Edit', exact=True).wait_for()
        page.get_by_role('button', name='Grid', exact=True).click()
        page.get_by_role('button', name='manual.pdf').click()
        panel = page.get_by_role('tabpanel')
        panel.get_by_text('This kind of file', exact=False).wait_for()
        self.assertEqual(panel.get_by_role('button', name='Edit', exact=True).count(), 0)
        self.assertEqual(panel.get_by_role('link', name='Download').get_attribute('href'),
                         '/api/download?host=nas&p=' + paths.b64(b'/srv/manual.pdf'))
        page.get_by_role('button', name='binary.dat').click()
        panel.locator('.hex .ed-line').first.wait_for()
        page.keyboard.press('Home')
        panel.get_by_role('button', name='Edit', exact=True).wait_for()
        self.assertIn('notes.txt', panel.locator('h3').inner_text())

    def test_conflict_keeps_changes_and_escape_does_not_close_the_tab(self):
        page = self.page
        self.folder()
        page.locator('#entries .open').click()
        self.edit('new text')
        self.f.transport.files['nas'][b'/srv/notes.txt'] = ('file', None, T, b'changed elsewhere')
        page.keyboard.press('Control+s')
        dialog = page.get_by_role('dialog')
        dialog.get_by_role('button', name='Save').click()
        dialog.get_by_text('Someone changed the file', exact=False).wait_for()
        page.keyboard.press('Escape')
        dialog.wait_for(state='hidden')
        self.assertIn('new text', page.get_by_role('tabpanel').inner_text())
        self.assertEqual(page.get_by_role('tab', name='unsaved changes').count(), 1)
        self.assertEqual(self.f.transport.files['nas'][b'/srv/notes.txt'][3], b'changed elsewhere')

    def hold_response(self, endpoint):
        # Deliver a completed response after the abort, as can happen during decoding.
        self.page.add_init_script('''
          const realFetch = window.fetch;
          window.fetch = async (url, options) => {
            const reply = await realFetch(url, options);
            if (url.startsWith('/api/ENDPOINT?') && !window.release) {
              const buffered = new Response(await reply.arrayBuffer(), {headers: reply.headers});
              await new Promise(resolve => { window.release = resolve; });
              return buffered;
            }
            return reply;
          };
        '''.replace('ENDPOINT', endpoint))

    def test_closed_tab_cannot_install_a_late_edit_button(self):
        self.hold_response('bytes')
        page = self.page
        self.folder()
        page.locator('#entries .open').click()
        page.wait_for_function('() => !!window.release')
        page.get_by_role('button', name='Close').click()
        self.f.transport.files['nas'][b'/srv/notes.txt'] = ('file', None, T, b'fresh content')
        page.locator('#entries .open').click()
        page.get_by_role('button', name='Edit').wait_for()
        page.evaluate('window.release()')
        self.assertEqual(page.get_by_role('button', name='Edit').count(), 1)
        self.assertIn('fresh content', page.get_by_role('tabpanel').inner_text())
        self.assertNotIn('three', page.get_by_role('tabpanel').inner_text())

    def test_late_verify_does_not_replace_a_new_folder(self):
        self.hold_response('verify')
        page = self.page
        self.folder()
        page.wait_for_function('() => !!window.release')
        self.folder('backup')
        page.wait_for_function('() => document.querySelector("#status").textContent.includes("Checked on backup")')
        page.evaluate('window.release()')
        self.assertIn('Checked on backup', page.locator('#status').inner_text())
        self.assertIn('backup:', page.locator('#crumbs').inner_text())


if __name__ == '__main__':
    unittest.main()
