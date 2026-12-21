"""The server's timers (scheduler, nightly backup, alerts, security) run under serve() only. A test's App started them too, and they
outlived the test: two minutes on, the nightly backup made STORAGEFORGE_BACKUP_DIR of whichever test was running then (test_sites, on
GitHub's CI on 2026-11-13), and the alerts thread kept opening a database whose folder was gone."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import inspect
import shutil
import tempfile
import threading
import unittest
from unittest import mock

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import server

TIMERS = {'scheduler', 'nightly', 'alerts', 'security'}


class AppTimers(unittest.TestCase):
    def test_an_app_a_test_makes_starts_no_timer(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        db = dbfactory.make(self, f'{d}/idx.db')
        conn = db.connect()
        db.migrate(conn)
        conn.close()
        before = {t.ident for t in threading.enumerate()}
        server.App(db)
        started = {t.name for t in threading.enumerate() if t.ident not in before}
        self.assertFalse(started & TIMERS, started)
        self.assertTrue(any(n.startswith('scan-worker-') for n in started), started)     # scans queued by a test still run

    def test_serve_turns_them_on(self):
        self.assertIn('timers=True', inspect.getsource(server.serve))
        self.assertIn('start_loops(', inspect.getsource(server.serve))

    def test_every_loop_is_started_from_start_loops(self):
        """One place starts the controller's periodic loops, its own and the other modules' (BE-71)."""
        names = []

        class Recorded:
            def __init__(self, target, name, daemon):
                self.name, self.daemon = name, daemon

            def start(self):
                names.append((self.name, self.daemon))
        core = mock.Mock(spec=['alerts_wake', 'db', 'scan_done', '_schedule', '_nightly', '_alerts', '_security'])
        with mock.patch.object(server.threading, 'Thread', Recorded):
            server.start_loops(core, mock.Mock(), None, ('secret', print))
        self.assertEqual(sorted(n for n, _ in names), sorted(TIMERS | {'release-check', 'agent-ingest', 'netconsole', 'key-rotation',
                                                                       'filemap-warm', 'console-reaper'}))
        self.assertTrue(all(d for _, d in names), names)

    def test_a_loop_traces_what_its_body_raises_and_goes_on(self):
        calls, waits = [], []

        class Stop(BaseException):
            pass

        def body():
            calls.append(1)
            if len(calls) == 1:
                raise ValueError('first')
            raise Stop

        with mock.patch.object(server.errlog, 'trace') as trace, self.assertRaises(Stop):
            server._repeat(body, lambda: waits.append('w'), first=lambda: waits.append('first'))
        self.assertEqual((len(calls), waits, trace.call_count), (2, ['first', 'w'], 1))


if __name__ == '__main__':
    unittest.main()
