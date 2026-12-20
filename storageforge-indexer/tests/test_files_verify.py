"""SF Files: the folder in view, checked on its host and set against the index (owner's answer 8): new, gone, changed, unchecked,
truncated, unreachable, the index unavailable; and the loop's limits: reuse, rate limits, a newer folder cancelling an older check."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import threading
import time
import unittest

from storageforge_files import paths
from storageforge_files.transport import Entry, FakeTransport, TransportError
from storageforge_files.verify import Busy, Verifier, diff

from filesfake import Files, allow

T = 1_700_000_000


def e(name, type='file', size=1, mtime=T, target=None):
    return Entry(name=name, type=type, size=size, mtime=mtime, target=target)


def states(result):
    return {x['name']: x['state'] for x in result['entries']}


class Diff(unittest.TestCase):
    INDEX = {'entries': [{'name': 'same.txt', 'type': 'file', 'size': 1, 'mtime': T},
                         {'name': 'gone.txt', 'type': 'file', 'size': 1, 'mtime': T},
                         {'name': 'grown.txt', 'type': 'file', 'size': 1, 'mtime': T},
                         {'name': 'touched.txt', 'type': 'file', 'size': 1, 'mtime': T},
                         {'name': 'was-a-file', 'type': 'file', 'size': 1, 'mtime': T},
                         {'name': 'link', 'type': 'symlink', 'size': 0, 'mtime': T, 'target': '/a'},
                         {'name': 'dir', 'type': 'dir', 'size': None, 'mtime': T}], 'more': 0, 'scanned_at': T}

    LIVE = [e(b'same.txt'), e(b'grown.txt', size=9), e(b'touched.txt', mtime=T + 60), e(b'was-a-file', 'dir', 4096),
            e(b'link', 'symlink', 2, T, b'/b'), e(b'dir', 'dir', 4096, T + 999), e(b'new.txt'), e(b'pipe', 'fifo', 0)]

    def test_every_state(self):
        got = diff(self.INDEX, self.LIVE)
        self.assertEqual(states(got), {'same.txt': 'same', 'gone.txt': 'gone', 'grown.txt': 'changed', 'touched.txt': 'changed',
                                       'was-a-file': 'changed', 'link': 'changed', 'dir': 'same', 'new.txt': 'new', 'pipe': 'new'})
        self.assertEqual(got['counts'], {'same': 2, 'changed': 4, 'new': 2, 'gone': 1})
        grown = next(x for x in got['entries'] if x['name'] == 'grown.txt')
        self.assertEqual((grown['size'], grown['index']['size']), (9, 1))
        self.assertEqual(got['entries'][0]['type'], 'dir')       # folders first

    def test_a_cut_listing_leaves_entries_unchecked_rather_than_wrong(self):
        self.assertEqual(states(diff(self.INDEX, self.LIVE, live_truncated=True))['gone.txt'], 'unchecked')
        self.assertEqual(states(diff(self.INDEX | {'more': 5}, self.LIVE))['new.txt'], 'unchecked')

    def test_no_host_answer_is_the_index_unchecked_and_no_index_is_live_only(self):
        self.assertEqual(set(states(diff(self.INDEX, None)).values()), {'unchecked'})
        self.assertEqual(set(states(diff(None, self.LIVE)).values()), {'live'})

    def test_names_that_are_not_utf8_compare_as_bytes(self):
        import os
        odd = b'caf\xe9.txt'
        got = diff({'entries': [{'name': os.fsdecode(odd), 'type': 'file', 'size': 1, 'mtime': T}]}, [e(odd)])
        self.assertEqual(got['entries'][0]['state'], 'same')
        self.assertEqual(paths.unb64_name(got['entries'][0]['n']), odd)


class Loop(unittest.TestCase):
    def setUp(self):
        self.t = FakeTransport({'nas': {'/srv': ('dir', 0, T, None), '/srv/a': ('file', 1, T, b'a'), '/srv/b': ('dir', 0, T, None)}})

    def test_a_folder_checked_a_moment_ago_is_reused_unless_asked_again(self):
        v = Verifier(self.t)
        self.assertFalse(v.live('alice', 'nas', b'/srv')[3])
        self.assertTrue(v.live('bob', 'nas', b'/srv')[3])
        self.assertFalse(v.live('bob', 'nas', b'/srv', fresh=True)[3])
        self.assertEqual(len([c for c in self.t.calls if c[0] == 'list']), 2)

    def test_only_the_one_folder_is_listed_never_below_it(self):
        Verifier(self.t).live('alice', 'nas', b'/srv')
        self.assertEqual([c[:3] for c in self.t.calls], [('list', 'nas', b'/srv')])

    def test_a_person_over_their_rate_is_told_the_host_is_busy(self):
        v = Verifier(self.t, per_user_minute=2, wait=0.2, reuse=0)
        v.live('alice', 'nas', b'/srv')
        v.live('alice', 'nas', b'/srv/b')
        with self.assertRaises(Busy):
            v.live('alice', 'nas', b'/srv')
        v.live('bob', 'nas', b'/srv')                     # someone else is not held up

    def test_a_host_over_its_rate_is_busy_for_everyone(self):
        v = Verifier(self.t, per_host_minute=1, wait=0.2, reuse=0)
        v.live('alice', 'nas', b'/srv')
        with self.assertRaises(Busy):
            v.live('bob', 'nas', b'/srv/b')

    def test_a_newer_folder_cancels_the_older_check(self):
        v = Verifier(self.t, reuse=0)
        self.t.gate = threading.Event()
        got = {}

        def old():
            try:
                v.live('alice', 'nas', b'/srv', gen=1)
            except TransportError as exc:
                got['old'] = exc.kind
        th = threading.Thread(target=old)
        th.start()
        time.sleep(0.05)
        self.t.gate.set()
        self.t.gate = None
        v.live('alice', 'nas', b'/srv/b', gen=2)
        th.join(2)
        self.assertEqual(got.get('old'), 'cancelled')
        with self.assertRaises(TransportError):
            v.live('alice', 'nas', b'/srv', gen=1)        # an answer for a folder the person has left is not wanted

    def test_two_tabs_of_one_person_do_not_cancel_each_other(self):
        v = Verifier(self.t, reuse=0)
        v.live('alice', 'nas', b'/srv', gen=7, tab='tab-a')
        v.live('alice', 'nas', b'/srv/b', gen=1, tab='tab-b')           # a newer tab starts counting from 1
        with self.assertRaises(TransportError):
            v.live('alice', 'nas', b'/srv', gen=6, tab='tab-a')          # within one tab, an older folder is still not wanted

    def test_at_most_the_cap_with_truncated_said(self):
        many = {f'/big/{i:05d}': ('file', 1, T, b'x') for i in range(30)} | {'/big': ('dir', 0, T, None)}
        v = Verifier(FakeTransport({'nas': many}), cap=10)
        entries, truncated, _at, _cached = v.live('alice', 'nas', b'/big')
        self.assertEqual((len(entries), truncated), (10, True))


class Folder(unittest.TestCase):
    """The whole loop through the API: the index at once, then the check."""

    def setUp(self):
        idx = {'nas': {'/srv': [{'name': 'kept.txt', 'type': 'file', 'size': 1, 'mtime': T},
                                {'name': 'gone.txt', 'type': 'file', 'size': 1, 'mtime': T}]}}
        live = {'/srv': ('dir', 0, T, None), '/srv/kept.txt': ('file', 1, T, b'k'), '/srv/new.txt': ('file', 3, T, b'new')}
        self.f = Files(index_folders=idx, hosts={'nas': live, 'down': {}}, rules=[allow()])
        self.addCleanup(self.f.close)
        self.b = self.f.browser('alice', 'admin')
        self.p = paths.b64(b'/srv')

    def test_the_index_answers_first_and_the_check_corrects_it(self):
        first = self.f.browser('alice').get(f'/api/folder?host=nas&p={self.p}').get_json()
        self.assertEqual({x['name'] for x in first['entries']}, {'kept.txt', 'gone.txt'})
        self.assertEqual(first['index']['state'], 'ok')
        self.assertEqual(self.f.transport.calls, [])                  # nothing reached the host for that
        checked = self.f.browser('alice').get(f'/api/verify?host=nas&p={self.p}&gen=1').get_json()
        self.assertEqual(checked['state'], 'verified')
        self.assertEqual(states(checked), {'kept.txt': 'same', 'gone.txt': 'gone', 'new.txt': 'new'})
        self.assertEqual(checked['index']['scanned_at'], self.f.index.scanned_at)
        found = self.b.get('/api/disagreements').get_json()['disagreements']
        self.assertEqual((found[0]['host'], found[0]['path'], found[0]['new'], found[0]['gone']), ('nas', '/srv', 1, 1))

    def test_a_folder_that_differs_is_sent_back_to_the_index_and_a_refusal_does_not_fail_the_check(self):
        got = self.f.browser('alice').get(f'/api/verify?host=nas&p={self.p}').get_json()
        self.assertEqual(got['write_back']['state'], 'sent')
        body = [c for c in self.f.index.calls if c[0] == 'refresh'][-1][1]
        self.assertEqual((body['host'], body['complete'], body['user']), ('nas', True, 'authelia:alice'))
        self.assertEqual({paths.unb64_name(e['n']) for e in body['entries']}, {b'kept.txt', b'new.txt'})
        self.f.index.refused = 'this token may read the index, not correct it'
        got = self.f.browser('alice').get(f'/api/verify?host=nas&p={self.p}&fresh=1').get_json()
        self.assertEqual((got['state'], got['write_back']['state']), ('verified', 'refused'))

    def test_a_folder_as_the_index_has_it_sends_nothing(self):
        self.f.transport.files['nas'][b'/srv/gone.txt'] = ('file', 1, T, b'g')
        del self.f.transport.files['nas'][b'/srv/new.txt']
        got = self.f.browser('alice').get(f'/api/verify?host=nas&p={self.p}').get_json()
        self.assertIsNone(got['write_back'])
        self.assertFalse([c for c in self.f.index.calls if c[0] == 'refresh'])

    def test_an_unreachable_host_keeps_the_index_view_marked_could_not_check(self):
        self.f.transport.unreachable.add('nas')
        got = self.f.browser('alice').get(f'/api/verify?host=nas&p={self.p}').get_json()
        self.assertEqual(got['state'], 'unreachable')
        self.assertIn('Connection refused', got['why'])
        self.assertEqual(set(states(got).values()), {'unchecked'})

    def test_with_the_index_down_the_folder_is_live_only(self):
        self.f.index.down = True
        first = self.f.browser('alice').get(f'/api/folder?host=nas&p={self.p}').get_json()
        self.assertEqual((first['index']['state'], first['entries']), ('unavailable', []))
        got = self.f.browser('alice').get(f'/api/verify?host=nas&p={self.p}').get_json()
        self.assertEqual(got['state'], 'index-unavailable')
        self.assertEqual(set(states(got)), {'kept.txt', 'new.txt'})
        self.assertEqual(self.f.browser('alice').get('/api/search?q=kept').status_code, 503)

    def test_a_folder_outside_what_the_host_serves_is_denied_not_hidden(self):
        self.f.transport.served['nas'] = [b'/home']
        got = self.f.browser('alice').get(f'/api/verify?host=nas&p={self.p}').get_json()
        self.assertEqual(got['state'], 'denied')
        self.assertEqual(len(got['entries']), 2)

    def test_the_rules_filter_the_live_listing_too(self):
        self.f.set_rules([allow(paths='/srv/kept.txt')])
        got = self.f.browser('alice').get(f'/api/verify?host=nas&p={paths.b64(b"/srv")}').get_json()
        self.assertEqual(got['access'], 'way')
        self.assertEqual([x['name'] for x in got['entries']], ['kept.txt'])
        self.assertNotIn('hidden', got)


if __name__ == '__main__':
    unittest.main()
