"""A moment as people read it (when.py, BE-75). Every place that prints a moment as YYYY-MM-DD HH:MM says which clock it is, and it is one
clock: UTC. Before, alert and notice texts were in the controller's local time and said nothing, the CLI mixed UTC and local time in one
program, and a workstation install that was not in UTC showed two times for one moment with no way to tell them apart. An open alert whose
text changes only in its time is the same alert: it is not opened or pushed again."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
from storageforge_index import alerts, errlog, pstore, rotate_keys

AT = 1764252300          # 2025-11-27 14:05 UTC, 09:05 in New York


class InNewYork(unittest.TestCase):
    """The controller's clock set to a zone that is not UTC, so a text in local time shows."""
    def setUp(self):
        was = os.environ.get('TZ')
        os.environ['TZ'] = 'America/New_York'
        time.tzset()

        def back():
            if was is None:
                os.environ.pop('TZ', None)
            else:
                os.environ['TZ'] = was
            time.tzset()
        self.addCleanup(back)


class Moment(InNewYork):
    def test_a_moment_is_in_utc_and_says_so_whatever_the_controller_clock(self):
        from storageforge_index.when import moment
        self.assertEqual(moment(AT), '2025-11-27 14:05 UTC')
        self.assertEqual(moment(AT, seconds=True), '2025-11-27 14:05:00 UTC')
        self.assertEqual(moment(float(AT) + 0.9), '2025-11-27 14:05 UTC')

    def test_no_moment_is_the_word_the_caller_gives(self):
        from storageforge_index.when import moment
        self.assertEqual(moment(None), 'never')
        self.assertEqual(moment(None, none='—'), '—')
        self.assertEqual(moment(0, none='-'), '-', 'the epoch itself is never a real time here')

    def test_now_is_a_moment_too(self):
        from storageforge_index.when import moment, now_text
        with mock.patch('time.time', lambda: AT):
            self.assertEqual(now_text(), moment(AT))


class Db(InNewYork):
    def setUp(self):
        super().setUp()
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        self.db = dbfactory.make(self, tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)


class AlertTexts(Db):
    def test_an_alert_text_names_the_clock_of_its_time(self):
        alerts.set_setting(self.conn, rotate_keys.FAILED, {'kek': {'why': 'the enclave is locked', 'since': AT}}, 'test')
        self.assertIn('failing since 2025-11-27 14:05 UTC', rotate_keys.problems(self.conn)['rotation-failed:kek'][3])
        self.conn.execute("""INSERT INTO host_log_status (host, collected_at, state, pstore_at, pstore_records, pstore_read, pstore_note)
                             VALUES ('nas', :t, 'ok', :t, 1, 0, 'it could not be read')""", {'t': AT})
        self.assertIn('the newest written 2025-11-27 14:05 UTC', pstore.problems(self.conn, now=AT + 60)['log-pstore:nas'][3])


class AnOpenAlertWhoseTimeTextChanged(Db):
    """Alerts are kept by key, and the message of an open one is replaced in place. One that was opened before this change, with its time
    in local time and no clock named, gets the new text at the next look and is not opened or pushed a second time."""
    def test_it_is_the_same_alert(self):
        sent, said = [], {}
        source = lambda conn: {'agent-silent:nas': ('agent-silent', 'nas', 'The agent on nas went silent', said['text'], 'warn')}
        for p in (mock.patch.object(alerts, '_sources', lambda now: (('agentwatch', source),)),
                  mock.patch.object(alerts, 'send', lambda cfg, title, message, level='warn', extra=None: sent.append(title) or ['recorded']),
                  mock.patch.object(alerts, '_owned', {}),
                  mock.patch.object(errlog, 'trace', lambda: None)):
            p.start()
            self.addCleanup(p.stop)
        said['text'] = 'last heard 2025-11-27 09:05: stopped, wiped, cut off, or hiding what it sees'
        alerts.evaluate(self.db)
        self.assertEqual(sent, ['The agent on nas went silent'])
        said['text'] = 'last heard 2025-11-27 14:05 UTC: stopped, wiped, cut off, or hiding what it sees'
        alerts.evaluate(self.db)
        self.assertEqual(sent, ['The agent on nas went silent'], 'not pushed again')
        self.assertEqual(self.conn.all("SELECT state, message FROM alerts WHERE alert_key = 'agent-silent:nas'"), [('open', said['text'])])
        self.assertEqual(self.conn.scalar("SELECT count(*) FROM notification_events WHERE alert_key = 'agent-silent:nas' AND event = 'opened'"), 1)


if __name__ == '__main__':
    unittest.main()
