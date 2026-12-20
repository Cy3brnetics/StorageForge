"""The code receiver (codecatch.py): the sign-in service's one-time codes, caught from its mail on the compose network and kept in memory.
What must hold: the code is read from Authelia 4.39's own mail (a real one, captured from the pinned image: fixtures/authelia_otc_4.39.eml)
and from nothing else; nothing is taken before STARTTLS, over less than TLS 1.3, past 64 KB, from an address that is not the sign-in
service's, or for a recipient the envelope does not name; a code lives 5 minutes, or 10 after it was first shown; and no code is ever
written to a log line."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import contextlib
import io
import ipaddress
import logging
import shutil
import smtplib
import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from storageforge_index import authelia, codecatch, errlog

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
REAL = (FIXTURES / 'authelia_otc_4.39.eml').read_bytes()
EVENT = (FIXTURES / 'authelia_event_4.39.eml').read_bytes()
CODE, TO = 'CB43VL7N', 'ana@invite.invalid'


class Parse(unittest.TestCase):
    def test_parse_real_authelia_mail(self):
        self.assertEqual(codecatch.parse(REAL), (TO, CODE))

    def test_the_other_mails_it_sends_have_no_code(self):
        self.assertIsNone(codecatch.parse(EVENT), 'second factor added: no code in it')

    def test_a_code_only_where_its_template_puts_it(self):
        self.assertIsNone(codecatch.parse(b''))
        self.assertIsNone(codecatch.parse(b'\x00\xff' * 100))
        self.assertIsNone(codecatch.parse(REAL.replace(b'The following one-time code should only be used in the prompt displayed in =',
                                                       b'Here is a word you might like to see in the prompt displayed in =')))
        self.assertIsNone(codecatch.parse(REAL.replace(CODE.encode(), b'cb43vl7n')))
        self.assertIsNone(codecatch.parse(REAL.replace(b'To: "ana" <ana@invite.invalid>', b'To: someone')))
        two = REAL.replace(b'To: "ana" <ana@invite.invalid>', b'To: "ana" <ana@invite.invalid>, <bob@invite.invalid>')
        self.assertIsNone(codecatch.parse(two), 'one recipient, or no code')


class Store(unittest.TestCase):
    def test_store_expiry(self):
        s = codecatch.CodeStore()
        s.put('Ana@Invite.invalid', 'AAAA1111', 1000)
        self.assertEqual(s.take(TO, 1000 + 299), 'AAAA1111', 'the address in any case')
        self.assertEqual(s.take(TO, 1000 + 299), 'AAAA1111', 'take does not delete: a reload shows it again')
        self.assertIsNone(s.take(TO, 1000 + 300), 'Authelia\'s own expiry: 5 minutes')
        s.put(TO, 'BBBB2222', 2000)
        s.put(TO, 'CCCC3333', 2010)
        self.assertEqual(s.take(TO, 2011), 'CCCC3333', 'the newest')
        self.assertIsNone(s.take('bob@invite.invalid', 2011))

    def test_shown_for_ten_minutes_at_most(self):
        s = codecatch.CodeStore(ttl=3600)                 # an expiry longer than the showing, to see the second rule alone
        s.put(TO, 'AAAA1111', 0)
        self.assertEqual(s.take(TO, 100), 'AAAA1111')     # first shown at 100
        self.assertEqual(s.take(TO, 699), 'AAAA1111')
        self.assertIsNone(s.take(TO, 700))

    def test_take_with_first_says_when_it_is_shown_the_first_time(self):
        s = codecatch.CodeStore()
        s.put(TO, 'AAAA1111', 0)
        self.assertEqual(s.take_with_first(TO, 1), ('AAAA1111', True))
        self.assertEqual(s.take_with_first(TO, 2), ('AAAA1111', False))
        self.assertEqual(s.take_with_first('bob@invite.invalid', 2), (None, False))

    def test_bounded(self):
        s = codecatch.CodeStore()
        for i in range(5000):
            s.put(f'p{i}@invite.invalid', 'AAAA1111', 0)
        self.assertLessEqual(len(s), codecatch.MAX_CODES)


class Receiver(unittest.TestCase):
    """The receiver on loopback, with the certificate `authelia init` makes for it, signed by the internal one."""
    peer = '127.0.0.1'

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfcodes-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        authelia.internal_certificate(self.tmp)
        authelia.smtp_certificate(self.tmp)
        self.store = codecatch.CodeStore()
        self.server = codecatch.Server('127.0.0.1', 0, self.tmp / 'smtp.crt', self.tmp / 'smtp.key', self.store, peer=self.peer)
        self.server.start()
        self.addCleanup(self.server.stop)
        # as the sign-in service checks it: the internal certificate as the only authority, the name storageforge, TLS 1.3
        self.ctx = ssl.create_default_context(cafile=str(self.tmp / 'authelia.crt'))
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        # Go's checker (Authelia's) asks no key usage of an authority; the internal certificate installs already have was made with none,
        # which Python 3.13's strict default refuses. tests/test_setup_docker.py has the real Authelia check it
        self.ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT

    def smtp(self) -> smtplib.SMTP:
        s = smtplib.SMTP('127.0.0.1', self.server.port, timeout=10)
        s._host = 'storageforge'                       # the name the certificate is checked for (smtplib takes it from here)
        self.addCleanup(s.close)
        return s

    def send(self, message=REAL, rcpt=TO) -> smtplib.SMTP:
        s = self.smtp()
        s.ehlo('localhost')
        s.starttls(context=self.ctx)
        s.ehlo('localhost')
        s.sendmail('signin@localhost.invalid', [rcpt], message)
        return s

    def test_full_receive(self):
        s = self.send()
        s.quit()
        self.assertEqual(self.store.take(TO, time.time()), CODE)

    def test_the_setup_page_can_tell_whether_it_runs(self):
        on = {'STORAGEFORGE_CODECATCH': '1'}
        self.assertEqual(codecatch.status({}), 'off', 'not asked for: nothing to say')
        with mock.patch.object(codecatch, 'RUNNING', None):
            self.assertEqual(codecatch.status(on), 'down', 'asked for, and it did not start')
        with mock.patch.object(codecatch, 'RUNNING', self.server):
            self.assertEqual(codecatch.status(on), 'running')
            self.server.stop()
            self.assertEqual(codecatch.status(on), 'down', 'it stopped')

    def test_the_certificate_is_the_internal_ones_for_the_name_storageforge(self):
        s = self.smtp()
        s.ehlo('localhost')
        s._host = 'authelia'
        with self.assertRaises(ssl.SSLCertVerificationError):
            s.starttls(context=self.ctx)

    def test_starttls_required(self):
        s = self.smtp()
        code, _ = s.ehlo('localhost')
        self.assertEqual(code, 250)
        self.assertIn('starttls', s.esmtp_features)
        self.assertEqual(s.docmd('MAIL FROM:<signin@localhost.invalid>')[0], 530)
        self.assertEqual(s.docmd('RCPT TO:<ana@invite.invalid>')[0], 530)
        self.assertEqual(s.docmd('DATA')[0], 530)
        self.assertEqual(s.noop()[0], 250)
        self.assertEqual(s.docmd('RSET')[0], 250)
        self.assertEqual(s.quit()[0], 221)
        self.assertIsNone(self.store.take(TO, time.time()))

    def test_less_than_tls_1_3_is_refused(self):
        old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        old.load_verify_locations(str(self.tmp / 'authelia.crt'))
        old.verify_flags &= ~ssl.VERIFY_X509_STRICT
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        s = self.smtp()
        s.ehlo('localhost')
        with self.assertRaises((ssl.SSLError, smtplib.SMTPServerDisconnected, ConnectionError)):
            s.starttls(context=old)

    def test_oversize_refused(self):
        s = self.smtp()
        s.ehlo('localhost')
        s.starttls(context=self.ctx)
        s.ehlo('localhost')
        self.assertEqual(s.docmd(f'MAIL FROM:<signin@localhost.invalid> SIZE={codecatch.MAX_MESSAGE + 1}')[0], 552)
        big = REAL + b'\r\n' + (b'x' * 998 + b'\r\n') * (codecatch.MAX_MESSAGE // 1000 + 1)
        with self.assertRaises((smtplib.SMTPDataError, smtplib.SMTPServerDisconnected, smtplib.SMTPSenderRefused)) as got:
            s.sendmail('signin@localhost.invalid', [TO], big)
        if isinstance(got.exception, smtplib.SMTPDataError):
            self.assertEqual(got.exception.smtp_code, 552)
        self.assertIsNone(self.store.take(TO, time.time()))

    def test_a_line_longer_than_smtp_allows_ends_the_connection(self):
        s = self.smtp()
        s.ehlo('localhost')
        s.send(b'NOOP ' + b'x' * 5000 + b'\r\n')
        self.assertEqual(s.getreply()[0], 500)

    def test_the_recipient_must_be_the_envelopes(self):
        s = self.send(rcpt='bob@invite.invalid')
        s.quit()
        self.assertIsNone(self.store.take(TO, time.time()))
        self.assertIsNone(self.store.take('bob@invite.invalid', time.time()))

    def test_codes_never_logged(self):
        """A full receive, a mail with no code, a refused one and a broken one, with every log the process has captured: no code."""
        out, err, said = io.StringIO(), io.StringIO(), []
        records = io.StringIO()
        handler = logging.StreamHandler(records)
        root = logging.getLogger()
        root.addHandler(handler)
        old_level = root.level
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(root.setLevel, old_level)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(errlog, 'say', side_effect=lambda line, *a, **k: said.append(str(line))):
            self.send().quit()
            self.send(EVENT).quit()
            self.send(rcpt='bob@invite.invalid').quit()
            with mock.patch.object(codecatch, 'parse', side_effect=ValueError(f'broken near {CODE}')):
                self.send().quit()
            s = self.smtp()
            s.ehlo('localhost')
            s.starttls(context=self.ctx)
            s.ehlo('localhost')
            with contextlib.suppress(smtplib.SMTPException):
                s.sendmail('signin@localhost.invalid', [TO], REAL + b'x' * (codecatch.MAX_MESSAGE + 10))
            time.sleep(0.2)
        self.assertEqual(self.store.take(TO, time.time()), CODE, 'it was caught')
        logged = out.getvalue() + err.getvalue() + records.getvalue() + '\n'.join(said)
        self.assertNotIn(CODE, logged)
        self.assertNotIn(CODE.lower(), logged.lower())

    # ── the guards, one by one ──────────────────────────────────────
    def raw(self) -> socket.socket:
        """A plain socket past the greeting, for what smtplib will not send."""
        sock = socket.create_connection(('127.0.0.1', self.server.port), timeout=10)
        self.addCleanup(sock.close)
        self.assertTrue(self.read(sock).startswith(b'220'))
        return sock

    @staticmethod
    def read(sock) -> bytes:
        buf = b''
        while not buf.endswith(b'\r\n') or buf.split(b'\r\n')[-2][3:4] == b'-':
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf

    def closed(self, sock) -> bool:
        try:
            return sock.recv(100) == b''
        except (ConnectionResetError, TimeoutError):
            return True

    def test_a_command_sent_with_starttls_in_the_same_packet_ends_the_connection(self):
        sock = self.raw()
        sock.sendall(b'EHLO localhost\r\n')
        self.read(sock)
        sock.sendall(b'STARTTLS\r\nMAIL FROM:<x@y.invalid>\r\n')        # pipelined: would run inside TLS (CVE-2011-0411)
        self.assertTrue(self.read(sock).startswith(b'501'))
        self.assertTrue(self.closed(sock))

    def test_too_many_errors_end_the_connection(self):
        sock = self.raw()
        replies = b''
        for _ in range(codecatch.MAX_ERRORS):
            sock.sendall(b'BOGUS\r\n')
            replies += self.read(sock)
        if b'421' not in replies:
            replies += self.read(sock)                    # the last 502 and the 421 may come apart
        self.assertEqual(replies.count(b'502'), codecatch.MAX_ERRORS)
        self.assertIn(b'421', replies)
        self.assertTrue(self.closed(sock))

    def test_the_recipients_are_capped(self):
        s = self.smtp()
        s.ehlo('localhost')
        s.starttls(context=self.ctx)
        s.ehlo('localhost')
        self.assertEqual(s.mail('signin@localhost.invalid')[0], 250)
        got = [s.rcpt(f'p{i}@invite.invalid')[0] for i in range(codecatch.MAX_RCPT + 1)]
        self.assertEqual(got, [250] * codecatch.MAX_RCPT + [452])

    def test_dots_are_unstuffed_and_a_lone_dot_ends_the_message(self):
        seen = []
        with mock.patch.object(codecatch, 'parse', side_effect=lambda m: seen.append(m)):
            s = self.smtp()
            s.ehlo('localhost')
            s.starttls(context=self.ctx)
            s.ehlo('localhost')
            s.mail('signin@localhost.invalid')
            s.rcpt(TO)
            s.putcmd('DATA')
            self.assertEqual(s.getreply()[0], 354)
            s.send(b'Subject: x\r\n\r\n..starts with a dot\r\n.\r\n')
            self.assertEqual(s.getreply()[0], 250)
            self.assertEqual(s.noop()[0], 250, 'the lone dot ended it: the next line is a command again')
            s.quit()
        self.assertEqual(seen, [b'Subject: x\r\n\r\n.starts with a dot\r\n'])

    def test_an_idle_connection_is_closed(self):
        with mock.patch.object(codecatch, 'TIMEOUT', 0.5):
            sock = self.raw()
            sock.settimeout(5)
            started = time.monotonic()
            self.assertTrue(self.closed(sock))
            self.assertLess(time.monotonic() - started, 4)

    def test_more_connections_than_the_slots_are_told_to_come_back(self):
        server = codecatch.Server('127.0.0.1', 0, self.tmp / 'smtp.crt', self.tmp / 'smtp.key', self.store, peer=self.peer)
        server.slots = threading.BoundedSemaphore(2)
        server.start()
        self.addCleanup(server.stop)
        held = []
        for _ in range(2):
            sock = socket.create_connection(('127.0.0.1', server.port), timeout=10)
            self.addCleanup(sock.close)
            self.assertTrue(self.read(sock).startswith(b'220'))
            held.append(sock)
        extra = socket.create_connection(('127.0.0.1', server.port), timeout=10)
        self.addCleanup(extra.close)
        self.assertTrue(self.read(extra).startswith(b'421'))
        self.assertTrue(self.closed(extra))
        held[0].sendall(b'QUIT\r\n')
        self.read(held[0])
        time.sleep(0.2)
        again = socket.create_connection(('127.0.0.1', server.port), timeout=10)
        self.addCleanup(again.close)
        self.assertTrue(self.read(again).startswith(b'220'), 'a freed slot is taken again')


class Peers(unittest.TestCase):
    def test_a_new_address_is_looked_up_again_and_the_old_one_dropped(self):
        answers = [{ipaddress.ip_address('172.20.0.7')}]
        clock = [100.0]
        with mock.patch('storageforge_index.vault.resolve_ips', side_effect=lambda name, timeout: set(answers[0])) as looked, \
                mock.patch.object(codecatch.time, 'monotonic', side_effect=lambda: clock[0]):
            p = codecatch._Peers('authelia')
            self.assertTrue(p.allowed('172.20.0.7'))
            self.assertTrue(p.allowed('::ffff:172.20.0.7'), 'the same address, IPv4-mapped')
            self.assertEqual(looked.call_count, 1)
            answers[0] = {ipaddress.ip_address('172.20.0.9')}     # the container was made again
            self.assertFalse(p.allowed('172.20.0.9'), 'not within 5 seconds of the last lookup')
            clock[0] += 6
            self.assertTrue(p.allowed('172.20.0.9'))
            self.assertFalse(p.allowed('172.20.0.7'), 'the old address is gone')
            clock[0] += 31
            p.allowed('172.20.0.9')
            self.assertEqual(looked.call_count, 3, 'and every 30 seconds')


class OtherPeers(Receiver):
    """A receiver that takes mail only from the sign-in service's address: anyone else is told no and nothing is read."""
    peer = '192.0.2.1'

    def test_full_receive(self):
        s = smtplib.SMTP(timeout=10)
        try:
            code, _ = s.connect('127.0.0.1', self.server.port)
        except smtplib.SMTPConnectError as exc:
            code = exc.smtp_code
        except smtplib.SMTPServerDisconnected:
            code = 0
        self.assertIn(code, (554, 0))
        self.assertIsNone(self.store.take(TO, time.time()))

    test_the_certificate_is_the_internal_ones_for_the_name_storageforge = test_starttls_required = None
    test_less_than_tls_1_3_is_refused = test_oversize_refused = test_a_line_longer_than_smtp_allows_ends_the_connection = None
    test_the_recipient_must_be_the_envelopes = test_codes_never_logged = None
    test_a_command_sent_with_starttls_in_the_same_packet_ends_the_connection = test_too_many_errors_end_the_connection = None
    test_the_recipients_are_capped = test_dots_are_unstuffed_and_a_lone_dot_ends_the_message = test_an_idle_connection_is_closed = None
    test_more_connections_than_the_slots_are_told_to_come_back = None


class Local(unittest.TestCase):
    """`authelia codes` on the machine (docker compose exec): a person added from the shell has no invite page, so the shell asks the
    running server, over a Unix socket only this account opens, in a folder closed to others."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfcodesock-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tmp.chmod(0o700)
        self.path = self.tmp / 'codes.sock'
        self.store = codecatch.CodeStore()

    def test_the_shell_gets_the_live_codes(self):
        local = codecatch.Local(self.path, self.store).start()
        self.addCleanup(local.stop)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(codecatch.local_codes(self.path), [])
        self.store.put(TO, CODE, time.time() - 10)
        self.store.put('old@invite.invalid', 'ZZZZ9999', time.time() - 400)
        got = codecatch.local_codes(self.path)
        self.assertEqual([(g['address'], g['code']) for g in got], [(TO, CODE)])
        self.assertGreaterEqual(got[0]['age'], 10)

    def test_a_folder_others_can_enter_is_refused(self):
        self.tmp.chmod(0o755)
        with self.assertRaises(OSError):
            codecatch.Local(self.path, self.store).start()
        self.assertFalse(self.path.exists())

    def test_no_server_no_codes(self):
        with self.assertRaises(OSError):
            codecatch.local_codes(self.path)


class Listen(unittest.TestCase):
    def test_the_address_is_this_containers_on_its_network_never_every_interface(self):
        with mock.patch.object(socket, 'gethostname', return_value='abc123'), \
                mock.patch.object(socket, 'getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('172.20.0.5', 0))]):
            self.assertEqual(codecatch.listen_address({}), '172.20.0.5')
        self.assertEqual(codecatch.listen_address({'STORAGEFORGE_CODECATCH_LISTEN': '10.1.2.3'}), '10.1.2.3')
        with mock.patch.object(socket, 'getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.1.1', 0))]):
            self.assertIsNone(codecatch.listen_address({}), 'loopback is not the network the sign-in service is on')
        for bad in ('0.0.0.0', '::'):
            self.assertIsNone(codecatch.listen_address({'STORAGEFORGE_CODECATCH_LISTEN': bad}), 'never every interface')

    def test_on_only_when_asked(self):
        self.assertFalse(codecatch.enabled({}))
        self.assertFalse(codecatch.enabled({'STORAGEFORGE_CODECATCH': '0'}))
        self.assertTrue(codecatch.enabled({'STORAGEFORGE_CODECATCH': '1'}))


class Seen(unittest.TestCase):
    """Which code a person was last shown on their own page, so each is audited once: no copy of the code, and nothing kept past the
    longest a code lives."""

    def test_each_code_once_and_never_the_code_itself(self):
        seen = codecatch.Seen()
        self.assertTrue(seen.first('ana', 'K7Q2M9XA', 100.0))
        self.assertFalse(seen.first('ana', 'K7Q2M9XA', 101.0), 'the same code again: already audited')
        self.assertTrue(seen.first('ben', 'K7Q2M9XA', 101.0), 'per person')
        self.assertTrue(seen.first('ana', 'ZZ3P8W2B', 102.0), 'a new code')
        held = repr(vars(seen)) + repr(list(vars(seen).values()))
        self.assertNotIn('K7Q2M9XA', held)
        self.assertNotIn('ZZ3P8W2B', held)
        self.assertNotIn(b'K7Q2M9XA', b''.join(d for d, _ in seen._seen.values()))

    def test_nothing_is_held_past_the_life_of_a_code(self):
        seen = codecatch.Seen()
        seen.first('ana', 'K7Q2M9XA', 100.0)
        seen.first('ben', 'ZZ3P8W2B', 150.0)
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen.forget(100.0 + codecatch.TTL), 1, 'ana\'s: no code lives TTL after it was first shown')
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen.first('ana', 'K7Q2M9XA', 100.0 + codecatch.TTL), 'forgotten: shown again, audited again')
        seen.forget(1e9)
        self.assertEqual(len(seen), 0)


if __name__ == '__main__':
    unittest.main()
