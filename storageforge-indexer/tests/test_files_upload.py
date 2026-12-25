"""SF Files phase 2, uploads (the owner's answers 10 and 11): staged in the container, scanned by its own clamd, copied to the host only
when clean, quarantined otherwise, failing closed. The clamd here is a stand-in that speaks clamd's protocol (zVERSION, zINSTREAM) on a
Unix socket of the test's own and flags the EICAR test string, as the real one does."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import hashlib
import io
import os
import shutil
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from pathlib import Path

from storageforge_files import paths, scanner, staging
from storageforge_files.web import create_app

from filesfake import Browser, Files, allow

T = 1_700_000_000
# the EICAR anti-virus test file, built here so no scanner on this machine flags this source
EICAR = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
EICAR_ZIP_ENCRYPTED = b'PK\x03\x04\x14\x00\x01\x00'          # a zip whose first entry says it is encrypted


class FakeClamd(threading.Thread):
    """clamd's protocol on a Unix socket: VERSION names the signatures' date; INSTREAM finds EICAR, reports an encrypted zip as
    Heuristics.Encrypted.Zip, and refuses streams over limit bytes."""

    def __init__(self, path: str, signatures_at: float | None = None, limit: int = 1 << 20):
        super().__init__(daemon=True)
        self.path, self.limit = path, limit
        self.signatures_at = signatures_at or time.time() - 3600
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(8)
        self.scans = 0

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                cmd = b''
                while not cmd.endswith(b'\0'):
                    got = conn.recv(1)
                    if not got:
                        break
                    cmd += got
                if cmd == b'zVERSION\0':
                    when = time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(self.signatures_at))
                    conn.sendall(f'ClamAV 1.4.1/27493/{when}\0'.encode())
                elif cmd == b'zINSTREAM\0':
                    self.scans += 1
                    data = b''
                    while True:
                        n = struct.unpack('>I', self._exact(conn, 4))[0]
                        if n == 0:
                            break
                        data += self._exact(conn, n)
                        if len(data) > self.limit:
                            conn.sendall(b'INSTREAM size limit exceeded. ERROR\0')
                            break
                    else:
                        pass
                    if len(data) <= self.limit:
                        if EICAR in data:
                            conn.sendall(b'stream: Win.Test.EICAR_HDB-1 FOUND\0')
                        elif data.startswith(EICAR_ZIP_ENCRYPTED):
                            conn.sendall(b'stream: Heuristics.Encrypted.Zip FOUND\0')
                        else:
                            conn.sendall(b'stream: OK\0')

    @staticmethod
    def _exact(conn, n):
        buf = b''
        while len(buf) < n:
            got = conn.recv(n - len(buf))
            if not got:
                raise OSError('short')
            buf += got
        return buf

    def stop(self):
        self.sock.close()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sffu-', dir='/tmp'))       # a short path: a Unix socket's is at most 107 bytes
        real = shutil.disk_usage(self.tmp)          # half full, whatever this machine's /tmp holds: the staging area refuses near its end
        usage = patch.object(shutil, 'disk_usage', return_value=type(real)(real.total, real.total // 2, real.total // 2))
        usage.start()
        self.addCleanup(usage.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sock = str(self.tmp / 'clamd.sock')
        self.clamd = FakeClamd(self.sock)
        self.clamd.start()
        self.addCleanup(self.clamd.stop)


class Scanner(Base):
    def test_clean_flagged_and_unscannable(self):
        c = scanner.Clamd(self.sock)
        for content, state in ((b'hello', 'clean'), (b'xx' + EICAR, 'flagged'), (EICAR_ZIP_ENCRYPTED + b'rest', 'unscannable'),
                               (os.urandom(2 << 20), 'unscannable')):
            f = self.tmp / 'f'
            f.write_bytes(content)
            self.assertEqual(c.scan(f).state, state, content[:12])
        self.assertEqual(c.scan(self.tmp / 'f').signatures.split('/')[1], '27493')

    def test_failed_unix_connect_closes_the_socket(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            with patch.object(socket, 'socket', return_value=sock):
                result = scanner.Clamd(str(self.tmp / 'missing.sock')).scan(self.tmp / 'f')
            self.assertEqual(result.state, 'unscannable')
            self.assertEqual(sock.fileno(), -1)

    def test_it_fails_closed_when_the_scanner_is_down_or_its_signatures_are_old(self):
        f = self.tmp / 'f'
        f.write_bytes(b'hello')
        self.assertEqual(scanner.Clamd(str(self.tmp / 'nobody.sock')).scan(f).state, 'unscannable')
        self.clamd.signatures_at = time.time() - 8 * 86400
        got = scanner.Clamd(self.sock).scan(f)
        self.assertEqual((got.state, 'older than 7 days' in got.why), ('unscannable', True))
        self.assertEqual(self.clamd.scans, 0)                                # not even sent

    def test_answers_it_does_not_know_are_not_clean(self):
        for answer in ('', 'stream: OK extra', 'stream: x FOUND; rm', 'garbage'):
            self.assertNotEqual(scanner.verdict_of(answer).state, 'clean', answer)


class StagingArea(Base):
    def test_limits_per_file_and_per_person_and_the_sweep(self):
        st = staging.Staging(self.tmp / 'stage', file_most=10, user_most=15)
        part = st.receive('alice', io.BytesIO(b'0123456789'), 10)
        self.assertEqual(oct(part['path'].stat().st_mode & 0o777), '0o600')
        with self.assertRaises(staging.StagingError):
            st.receive('alice', io.BytesIO(b'01234567'), 8)                 # over her 15 while the first is staged
        st.receive('bob', io.BytesIO(b'01234567'), 8)                       # another person is not held up
        with self.assertRaises(staging.StagingError):
            st.receive('carol', io.BytesIO(b'01234567890'), None)           # a file over 10, its length unsaid
        self.assertEqual(len(list((self.tmp / 'stage' / 'parts').iterdir())), 2)
        st.drop(part['id'])
        old = time.time() + staging.PART_KEEP + 10
        for p in (self.tmp / 'stage' / 'parts').iterdir():
            os.utime(p, (time.time() - staging.PART_KEEP - 10,) * 2)
        self.assertEqual(st.sweep(old)['parts'], 0)                         # bob's is still being uploaded
        st._owner.clear()
        self.assertEqual(st.sweep(old)['parts'], 1)


class ParallelQuota(Base):
    def test_disk_space_includes_pending_writes_but_not_already_written_bytes(self):
        st = staging.Staging(self.tmp / 'stage')
        usage = type(shutil.disk_usage(self.tmp))
        with patch.object(shutil, 'disk_usage', return_value=usage(100, 75, 25)):
            st._reserve('pending', 'alice', 10)
            with self.assertRaises(staging.StagingError):
                st.receive('bob', io.BytesIO(b'x' * 6), 6)
            st.drop('pending')
            st.receive('alice', io.BytesIO(b'x' * 10), 10)
        with patch.object(shutil, 'disk_usage', return_value=usage(100, 85, 15)):
            st.receive('bob', io.BytesIO(b'x' * 5), None)

    def test_quarantine_snapshot_and_live_reservations_share_the_lock(self):
        st = staging.Staging(self.tmp / 'stage', user_most=10)
        part = st.receive('alice', io.BytesIO(b'x' * 10), 10)
        snapshot = st._quarantine_sizes

        def check_snapshot():
            self.assertTrue(st._lock.locked())
            return snapshot()

        with patch.object(st, '_quarantine_sizes', check_snapshot):
            st.quarantine_part(part, 'alice', {}, {})
            with self.assertRaises(staging.StagingError):
                st.receive('alice', io.BytesIO(b'x'), 1)

    def test_a_second_upload_at_the_same_time_cannot_pass_the_quota_the_first_is_using(self):
        st = staging.Staging(self.tmp / 'stage', file_most=100, user_most=15)
        go = threading.Event()

        class Slow(io.RawIOBase):
            def __init__(self):
                self.sent = False

            def read(self, n=-1):
                if not self.sent:
                    self.sent = True
                    return b'0'
                go.wait(5)
                return b''
        first = threading.Thread(target=self._hold, args=(st, Slow()))
        first.start()
        for _ in range(100):
            if any((self.tmp / 'stage' / 'parts').iterdir()):
                break
            time.sleep(0.01)
        try:
            with self.assertRaises(staging.StagingError):
                st.receive('alice', io.BytesIO(b'x' * 10), 10)            # 10 declared beside the first's 10: over 15
        finally:
            go.set()
            first.join(5)

    def _hold(self, st, stream):
        try:
            st.receive('alice', stream, 10)
        except staging.StagingError:
            pass


class QuarantineCounts(Base):
    def test_quarantined_files_count_toward_the_limits_and_a_file_is_capped_at_the_scanners_limit(self):
        st = staging.Staging(self.tmp / 'stage', file_most=100, user_most=15, total_most=25)
        part = st.receive('alice', io.BytesIO(b'x' * 10), 10)
        st.quarantine_part(part, 'alice', {'state': 'flagged', 'why': 'x', 'signatures': ''}, {})
        with self.assertRaises(staging.StagingError):
            st.receive('alice', io.BytesIO(b'y' * 10), 10)                # 10 quarantined + 10: over her 15
        part = st.receive('bob', io.BytesIO(b'z' * 10), 10)
        st.quarantine_part(part, 'bob', {'state': 'flagged', 'why': 'x', 'signatures': ''}, {})
        with self.assertRaises(staging.StagingError):
            st.receive('carol', io.BytesIO(b'w' * 10), 10)                # 20 quarantined + 10: over 25 in all
        self.assertLessEqual(staging.FILE_MOST, staging.SCAN_MOST)
        self.assertEqual(staging.SCAN_MOST, 2000 << 20)

    def test_sweep_never_audits_a_failed_removal(self):
        st = staging.Staging(self.tmp / 'stage')
        part = st.receive('alice', io.BytesIO(b'x'), 1)
        st.quarantine_part(part, 'alice', {}, {})
        removed = []
        with patch.object(Path, 'unlink', side_effect=PermissionError('read-only')), self.assertRaises(PermissionError):
            st.sweep(time.time() + staging.QUARANTINE_KEEP + 60, on_remove=removed.append)
        self.assertEqual(removed, [])
        self.assertEqual(len(st.quarantined()), 1)

    def test_what_the_sweep_removes_is_told_so_it_can_be_audited(self):
        st = staging.Staging(self.tmp / 'stage')
        part = st.receive('alice', io.BytesIO(b'x'), 1)
        qid = st.quarantine_part(part, 'alice', {'state': 'flagged', 'why': 'x', 'signatures': ''}, {})
        removed = []
        st.sweep(time.time() + staging.QUARANTINE_KEEP + 60, on_remove=removed.append)
        self.assertEqual([(r['kind'], r['id'], r['user']) for r in removed], [('quarantine', qid, 'alice')])


class UploadRoute(Base):
    def setUp(self):
        super().setUp()
        self.f = Files(hosts={'nas': {'/srv': ('dir', 0, T, None), '/srv/old.txt': ('file', None, T, b'old')}},
                       rules=[allow(ops=('read', 'write'))])
        self.addCleanup(self.f.close)
        self.stage = staging.Staging(self.tmp / 'stage')
        self.app = create_app(self.f.data, self.f.library, self.f.trusted, staging=self.stage,
                              scanner=scanner.Clamd(self.sock))
        self.ed = Browser(self.app, 'erin', ['files-editors'])

    def upload(self, content: bytes, name=b'new.bin', who=None, headers=None, **q):
        b = who or self.ed
        qs = '&'.join([f'host=nas', f'p={paths.b64(b"/srv")}', f'name={paths.b64(name)}', *(f'{k}={v}' for k, v in q.items())])
        h = {**b.identity, 'Sec-Fetch-Site': 'same-origin', 'X-SF-Files-Upload': '1', **(headers or {})}
        return b.client.post(f'/api/upload?{qs}', data=content, headers=h, content_type='application/octet-stream', base_url='https://localhost')

    def test_a_clean_file_reaches_the_host_and_nothing_stays_staged(self):
        r = self.upload(b'hello world')
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.f.transport.files['nas'][b'/srv/new.bin'][3], b'hello world')
        self.assertEqual(r.get_json()['verdict']['state'], 'clean')
        self.assertEqual(list((self.tmp / 'stage' / 'parts').iterdir()), [])
        entry = [e for e in self.f.audit() if e['action'] == 'file.upload'][0]
        self.assertEqual((entry['outcome'], entry['detail']['sha256']), ('ok', hashlib.sha256(b'hello world').hexdigest()))

    def test_eicar_is_quarantined_never_copied_and_shown_to_its_owner_and_admins(self):
        r = self.upload(b'prefix ' + EICAR, b'evil.com')
        self.assertEqual(r.status_code, 422)
        self.assertEqual(r.get_json()['verdict'], {'state': 'flagged', 'why': 'Win.Test.EICAR_HDB-1', 'signatures': r.get_json()['verdict']['signatures']})
        self.assertNotIn(b'/srv/evil.com', self.f.transport.files['nas'])
        qid = r.get_json()['quarantined']
        self.assertEqual([q['id'] for q in self.ed.get('/api/quarantine').get_json()['quarantined']], [qid])
        self.assertEqual(Browser(self.app, 'eve', ['files-editors']).get('/api/quarantine').get_json()['quarantined'], [])
        admin = Browser(self.app, 'ada', ['files-admins'])
        self.assertEqual(len(admin.get('/api/quarantine').get_json()['quarantined']), 1)
        self.assertEqual(admin.post(f'/api/quarantine/{qid}/release').status_code, 403)             # waits for the second factor
        self.assertEqual(Browser(self.app, 'eve', ['files-editors']).post(f'/api/quarantine/{qid}/dismiss').status_code, 404)
        self.assertEqual(self.ed.post(f'/api/quarantine/{qid}/dismiss').status_code, 200)
        self.assertEqual(self.stage.quarantined(), [])
        self.assertTrue(any(e['outcome'] == 'quarantined: flagged' for e in self.f.audit()))

    def test_dismiss_does_not_claim_success_on_failure_or_a_concurrent_removal(self):
        qid = self.upload(EICAR).get_json()['quarantined']
        url = f'/api/quarantine/{qid}/dismiss'
        with patch.object(self.stage, 'remove_quarantined', return_value=None):
            self.assertEqual(self.ed.post(url).status_code, 404)
        with patch.object(shutil, 'rmtree', side_effect=PermissionError('read-only')):
            self.assertEqual(self.ed.post(url).status_code, 500)
        self.assertFalse(any(e['action'] == 'quarantine.dismiss' and e['outcome'] == 'ok' for e in self.f.audit()))
        self.assertEqual(len(self.stage.quarantined()), 1)

    def test_with_the_scanner_down_nothing_is_copied(self):
        self.clamd.stop()
        os.unlink(self.sock)
        r = self.upload(b'harmless')
        self.assertEqual(r.status_code, 422)
        self.assertEqual(r.get_json()['verdict']['state'], 'unscannable')
        self.assertNotIn(b'/srv/new.bin', self.f.transport.files['nas'])

    def test_an_upload_also_asks_when_the_controller_cannot_say_whether_it_is_managed(self):
        self.f.index.down = True
        r = self.upload(b'hello')
        self.assertEqual((r.status_code, r.get_json()['managed']), (409, 'unknown'))
        self.assertEqual(self.upload(b'hello', managed_ok='1').status_code, 200)

    def test_an_upload_records_the_hash_it_replaced_and_checks_the_hosts_hash(self):
        r = self.upload(b'x', b'old.txt', sha256=hashlib.sha256(b'old').hexdigest())
        self.assertEqual(r.status_code, 200)
        entry = [e for e in self.f.audit() if e['action'] == 'file.upload'][0]
        self.assertEqual((entry['detail']['old_sha256'], entry['detail']['managed']), (hashlib.sha256(b'old').hexdigest(), False))
        real = self.f.transport.write
        self.f.transport.write = lambda *a, **k: real(*a, **k) | {'sha256': '0' * 64}      # a host that wrote something else
        r = self.upload(b'other', b'new2.txt')
        self.assertEqual(r.status_code, 502)
        self.assertEqual([e for e in self.f.audit() if e['action'] == 'file.upload'][0]['outcome'], 'mismatch')

    def test_replacing_a_file_needs_its_hash_and_an_upload_needs_its_header(self):
        self.assertEqual(self.upload(b'x', b'old.txt').status_code, 409)
        r = self.upload(b'x', b'old.txt', sha256=hashlib.sha256(b'old').hexdigest())
        self.assertEqual(r.status_code, 200)
        self.assertIsNotNone(r.get_json()['backup'])
        self.assertEqual(self.upload(b'x', b'y.txt', headers={'X-SF-Files-Upload': ''}).status_code, 403)
        self.assertEqual(self.upload(b'x', b'y.txt', headers={'Sec-Fetch-Site': 'cross-site'}).status_code, 403)
        self.assertEqual(self.upload(b'x', b'y.txt', who=Browser(self.app, 'vic', ['files-viewers'])).status_code, 403)
        self.assertEqual(self.upload(b'x', b'../etc').status_code, 400)


if __name__ == '__main__':
    unittest.main()


class SavesScanned(Base):
    """A save from the page is content entering a host from outside too (the owner's answers 10 and 12 (c); the security review H2):
    non-text content always goes through the scanner, and every save when an admin says so."""

    def setUp(self):
        super().setUp()
        self.f = Files(hosts={'nas': {'/srv': ('dir', 0, T, None), '/srv/a.bin': ('file', None, T, b'old')}}, rules=[allow(ops=('read', 'write'))])
        self.addCleanup(self.f.close)
        self.stage = staging.Staging(self.tmp / 'stage')
        self.app = create_app(self.f.data, self.f.library, self.f.trusted, staging=self.stage, scanner=scanner.Clamd(self.sock))
        self.ed = Browser(self.app, 'erin', ['files-editors'])

    def save(self, content: bytes, browser=None):
        return (browser or self.ed).post('/api/write', {'host': 'nas', 'p': paths.b64(b'/srv/a.bin'), 'sha256': hashlib.sha256(b'old').hexdigest(),
                                                        'content': base64.b64encode(content).decode()})

    def test_binary_content_is_scanned_and_eicar_is_quarantined_not_written(self):
        r = self.save(b'\x00' + EICAR)
        self.assertEqual(r.status_code, 422, r.get_json())
        self.assertEqual(r.get_json()['verdict']['state'], 'flagged')
        self.assertEqual(self.f.transport.files['nas'][b'/srv/a.bin'][3], b'old')
        self.assertEqual(self.save(b'\x00\x01clean').status_code, 200)
        self.assertEqual(self.clamd.scans, 2)

    def test_text_is_not_scanned_unless_every_save_is(self):
        self.assertEqual(self.save(b'plain text\n').status_code, 200)
        self.assertEqual(self.clamd.scans, 0)
        from storageforge_files import store
        with self.f.conn() as c:
            store.set_setting(c, 'scan_saves', 'all')
        self.f.transport.files['nas'][b'/srv/a.bin'] = ('file', None, T, b'old')
        self.assertEqual(self.save(EICAR).status_code, 422)
        self.assertEqual(self.f.transport.files['nas'][b'/srv/a.bin'][3], b'old')

    def test_without_a_scanner_binary_content_is_refused(self):
        r = self.f.browser('erin', 'editor').post('/api/write', {'host': 'nas', 'p': paths.b64(b'/srv/a.bin'),
                                                               'sha256': hashlib.sha256(b'old').hexdigest(),
                                                               'content': base64.b64encode(b'\x00bin').decode()})
        self.assertEqual(r.status_code, 503)
        self.assertEqual(self.f.transport.files['nas'][b'/srv/a.bin'][3], b'old')
