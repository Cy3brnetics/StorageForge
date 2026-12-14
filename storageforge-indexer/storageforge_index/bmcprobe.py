"""What a BMC on a management subnet answers, asked from the controller through the subnet's gateway (mgmtgw.py): the evidence its
checklist takes beside what a person ticks. Nothing here logs in, and nothing is sent that changes anything on the BMC.

    plain HTTP     GET / on 80: 'plain' when it answers with a page, 'redirect' when it only sends to https://, None when nothing answers
    TLS            a handshake on 443 that accepts any certificate and any version, to see what the BMC offers: the version, the
                   cipher, the certificate's SHA-256 and whether it signed itself. Below TLS 1.2 is weak
    Redfish        GET /redfish/v1/, the service root, which DMTF's Redfish lets anyone read: its version, vendor, product and UUID,
                   over TLS, or over plain HTTP when that is all it answers
    IPMI over LAN  RMCP on UDP 623, before any session: Get Channel Authentication Capabilities (whether it answers at all, IPMI 2.0,
                   anonymous login, null user names, the authentication types it takes) and Get Channel Cipher Suites (cipher suite 0,
                   which takes no password, is a finding wherever it is listed)

probe(address, ...) returns {'at', 'reached', 'http', 'tls', 'redfish', 'ipmi', 'findings'}; findings(result) says what the checklist
counts against the BMC. Every reply is read with a size limit and a timeout, and every string kept is cut and stripped of control
characters: a BMC is not trusted to say anything sensible.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import ssl
import time
import warnings

TIMEOUT = 3.0
MAX_BODY = 256 * 1024
RMCP = b'\x06\x00\xff\x07'                 # RMCP version 1.0, no ACK, sequence 0xff, class IPMI
CMD_AUTH_CAPS, CMD_CIPHERS = 0x38, 0x54     # Get Channel Authentication Capabilities, Get Channel Cipher Suites (netFn App)
WEAK_TLS = {'SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'}


def _text(v, n=80) -> str | None:
    if v is None:
        return None
    return re.sub(r'[\x00-\x1f\x7f]', '', str(v))[:n] or None


# ── IPMI over LAN, before a session ─────────────────────────────────
def ipmi_request(cmd: int, data: bytes, seq: int = 0) -> bytes:
    """An IPMI 1.5 message outside a session (authentication type none, session 0) to the BMC (0x20) from a remote console (0x81)."""
    head = bytes([0x20, 0x06 << 2])
    body = bytes([0x81, (seq & 0x3f) << 2, cmd]) + data
    msg = head + bytes([-sum(head) & 0xff]) + body + bytes([-sum(body) & 0xff])
    return RMCP + b'\x00' + b'\x00' * 8 + bytes([len(msg)]) + msg


def ipmi_reply(packet: bytes, cmd: int) -> tuple[int, bytes] | None:
    """(completion code, data) of a reply to cmd, or None when the packet is not one: RMCP of class IPMI, a session header of
    authentication type none (or with its 16-byte code), the message's two checksums right."""
    if len(packet) < 14 or packet[:4] != RMCP:
        return None
    off = 14 if packet[4] == 0 else 30
    if len(packet) < off:
        return None
    n = packet[off - 1]
    msg = packet[off:off + n]
    if n < 8 or len(msg) != n or sum(msg[:3]) & 0xff or sum(msg[3:]) & 0xff:
        return None
    if msg[1] >> 2 != 0x07 or msg[5] != cmd:           # netFn App response
        return None
    return msg[6], bytes(msg[7:-1])


def auth_caps(data: bytes) -> dict | None:
    """What Get Channel Authentication Capabilities says (IPMI 2.0, table 22-15)."""
    if len(data) < 4:
        return None
    types, status, ext = data[1], data[2], data[3]
    return {'channel': data[0] & 0x0f, 'v20': bool(types & 0x80 and ext & 0x02), 'v15': bool(ext & 0x01) or not types & 0x80,
            'auth_none': bool(types & 0x01), 'auth_md2': bool(types & 0x02), 'auth_md5': bool(types & 0x04), 'auth_password': bool(types & 0x10),
            'anonymous': bool(status & 0x01), 'null_users': bool(status & 0x02), 'per_message_off': bool(status & 0x10),
            'user_level_off': bool(status & 0x08), 'kg_set': bool(status & 0x20)}


def cipher_ids(records: bytes) -> list[int]:
    """The cipher suite IDs in Get Channel Cipher Suites' record data: 0xC0 then the ID, or 0xC1 then the ID and a 3-byte IANA number,
    each followed by its algorithm bytes, which are all below 0xC0."""
    out, i = [], 0
    while i < len(records):
        b = records[i]
        if b in (0xC0, 0xC1) and i + 1 < len(records):
            out.append(records[i + 1])
            i += 2 if b == 0xC0 else 5
        else:
            i += 1
    return sorted(set(out))


def probe_ipmi(address: str, port: int = 623, timeout: float = TIMEOUT) -> dict | None:
    """IPMI over LAN as the BMC answers it before any session; None when nothing answers on the port."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        def ask(cmd, data):
            for _ in range(2):
                try:
                    s.sendto(ipmi_request(cmd, data), (address, port))
                    while True:
                        pkt, _from = s.recvfrom(1024)
                        got = ipmi_reply(pkt, cmd)
                        if got is not None:
                            return got
                except (socket.timeout, TimeoutError):
                    continue
                except OSError:
                    return None
            return None
        got = ask(CMD_AUTH_CAPS, bytes([0x8e, 0x04]))      # the current channel, with IPMI 2.0 data; administrator
        if got is not None and got[0] != 0:
            got = ask(CMD_AUTH_CAPS, bytes([0x0e, 0x04]))  # an IPMI 1.5 BMC refuses the 2.0 bit
        if got is None:
            return None
        caps = auth_caps(got[1]) if got[0] == 0 else None
        out = {'answers': True, 'completion': got[0], **(caps or {})}
        records = b''
        for index in range(16):
            r = ask(CMD_CIPHERS, bytes([0x0e, 0x00, 0x80 | index]))
            if r is None or r[0] != 0 or len(r[1]) < 1:
                break
            records += r[1][1:]
            if len(r[1]) - 1 < 16:
                break
        out['ciphers'] = cipher_ids(records) if records else None
        out['cipher0'] = 0 in (out['ciphers'] or [])
        return out
    finally:
        s.close()


# ── HTTP, TLS and Redfish ───────────────────────────────────────────
def _context() -> ssl.SSLContext:
    """Anything the BMC offers, to see what that is: no check of its certificate, down to TLS 1.0. Nothing secret is sent."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers('ALL:@SECLEVEL=0')
    except (ValueError, ssl.SSLError):
        pass
    return ctx


def _get(address: str, port: int, path: str, tls: bool, timeout: float) -> tuple[int, dict, bytes] | None:
    conn = (http.client.HTTPSConnection(address, port, timeout=timeout, context=_context()) if tls
            else http.client.HTTPConnection(address, port, timeout=timeout))
    try:
        conn.request('GET', path, headers={'Accept': 'application/json', 'User-Agent': 'probe'})
        r = conn.getresponse()
        body = r.read(MAX_BODY)
        return r.status, {k.lower(): v for k, v in r.getheaders()}, body
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return None
    finally:
        conn.close()


def probe_http(address: str, port: int = 80, timeout: float = TIMEOUT) -> str | None:
    got = _get(address, port, '/', False, timeout)
    if got is None:
        return None
    status, headers, _ = got
    if 300 <= status < 400 and str(headers.get('location') or '').lower().startswith('https://'):
        return 'redirect'
    return 'plain'


def _self_signed(der: bytes) -> bool | None:
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        return cert.issuer == cert.subject
    except Exception:       # noqa: BLE001 - not a certificate this reads, or no library: unknown
        return None


def probe_tls(address: str, port: int = 443, timeout: float = TIMEOUT) -> dict | None:
    try:
        raw = socket.create_connection((address, port), timeout=timeout)
    except OSError:
        return None
    try:
        with _context().wrap_socket(raw, server_hostname=None) as s:
            der = s.getpeercert(binary_form=True) or b''
            version, cipher = s.version(), (s.cipher() or (None,))[0]
    except (OSError, ssl.SSLError, ValueError) as exc:
        raw.close()
        return {'error': _text(exc.__class__.__name__), 'weak': None}
    return {'version': _text(version, 16), 'cipher': _text(cipher), 'weak': version in WEAK_TLS,
            'fingerprint': hashlib.sha256(der).hexdigest() if der else None, 'self_signed': _self_signed(der) if der else None}


def probe_redfish(address: str, port: int, tls: bool, timeout: float = TIMEOUT) -> dict | None:
    got = _get(address, port, '/redfish/v1/', tls, timeout)
    if got is None or got[0] != 200:
        return None
    try:
        root = json.loads(got[2].decode('utf-8', 'replace'))
    except ValueError:
        return None
    if not isinstance(root, dict) or not (root.get('RedfishVersion') or '/redfish/v1' in str(root.get('@odata.id') or '')):
        return None
    return {'version': _text(root.get('RedfishVersion'), 16), 'vendor': _text(root.get('Vendor')), 'product': _text(root.get('Product')),
            'uuid': _text(root.get('UUID'), 40), 'over': 'https' if tls else 'http'}


# ── the whole probe ─────────────────────────────────────────────────
def probe(address: str, tcp=(80, 443), udp=(623,), http_port: int = 80, https_port: int = 443, ipmi_port: int = 623, timeout: float = TIMEOUT) -> dict:
    """What the BMC at address answers on the ports the subnet forwards (tcp, udp: a port not forwarded is not asked, and is None
    in the result). The *_port arguments are where those services are asked (a test's simulator listens elsewhere)."""
    out = {'at': int(time.time()), 'http': None, 'tls': None, 'redfish': None, 'ipmi': None,
           'asked': [n for n, on in (('http', 80 in tcp), ('tls', 443 in tcp), ('ipmi', 623 in udp)) if on]}
    if 80 in tcp:
        out['http'] = probe_http(address, http_port, timeout)
    if 443 in tcp:
        out['tls'] = probe_tls(address, https_port, timeout)
        if out['tls'] and not out['tls'].get('error'):
            out['redfish'] = probe_redfish(address, https_port, True, timeout)
    if out['redfish'] is None and out['http'] == 'plain':
        out['redfish'] = probe_redfish(address, http_port, False, timeout)
    if 623 in udp:
        out['ipmi'] = probe_ipmi(address, ipmi_port, timeout)
    out['reached'] = any(out[k] for k in ('http', 'tls', 'ipmi'))
    out['findings'] = findings(out)
    return out


def findings(result: dict | None) -> list[dict]:
    """[{'item', 'code', 'text'}]: what the probe counts against the BMC, under the checklist item it belongs to."""
    if not result:
        return []
    out = []
    if result.get('http') == 'plain':
        rf = result.get('redfish') or {}
        out.append({'item': 'https', 'code': 'http', 'text': 'it answers plain HTTP on 80' + (', Redfish too' if rf.get('over') == 'http' else '')
                    + ': an access hub and the gateway\'s LAN leg see what an operator sends it, its password too. Turn HTTP off on the BMC and use 443'})
    tls = result.get('tls') or {}
    if tls.get('weak'):
        out.append({'item': 'https', 'code': 'tls', 'text': f'its panel offers {tls.get("version")}: below TLS 1.2. Update its firmware, or turn the old versions off'})
    ipmi = result.get('ipmi') or {}
    if ipmi.get('answers'):
        if ipmi.get('cipher0'):
            out.append({'item': 'ipmi', 'code': 'cipher0', 'text': 'IPMI over LAN lists cipher suite 0, which logs in with no password: take it off the BMC\'s cipher suites'})
        if ipmi.get('anonymous') or ipmi.get('null_users'):
            out.append({'item': 'ipmi', 'code': 'anonymous', 'text': 'IPMI over LAN takes ' + ('an anonymous login' if ipmi.get('anonymous') else 'a null user name')
                        + ': turn it off on the BMC'})
        if ipmi.get('auth_none') or ipmi.get('auth_password'):
            out.append({'item': 'ipmi', 'code': 'auth', 'text': 'IPMI over LAN takes ' + ('no authentication' if ipmi.get('auth_none') else 'a password in the clear')
                        + ' for IPMI 1.5 sessions: turn those types off on the BMC'})
    return out


def summary(result: dict | None) -> str | None:
    """One line of what the probe saw, for the page."""
    if not result:
        return None
    if not result.get('reached'):
        return 'nothing answered the controller: the subnet is not routed to it yet, the gateway does not forward, or the BMC is off'
    bits = []
    rf, tls, ipmi = result.get('redfish') or {}, result.get('tls') or {}, result.get('ipmi') or {}
    if rf:
        bits.append(' '.join(x for x in ('Redfish', rf.get('version'), rf.get('vendor'), rf.get('product')) if x))
    if tls.get('version'):
        bits.append(f'{tls["version"]} ({tls.get("cipher")})' + (', a certificate it signed itself' if tls.get('self_signed') else ''))
    elif tls.get('error'):
        bits.append('no TLS handshake on 443')
    bits.append({'plain': 'plain HTTP on 80', 'redirect': 'HTTP on 80 sends to HTTPS'}.get(result.get('http'), 'nothing on 80'))
    if ipmi.get('answers'):
        bits.append('IPMI over LAN answers' + (f', cipher suites {", ".join(map(str, ipmi["ciphers"]))}' if ipmi.get('ciphers') else ''))
    elif 'ipmi' in (result.get('asked') or ()):
        bits.append('IPMI over LAN does not answer')
    return '; '.join(bits)
