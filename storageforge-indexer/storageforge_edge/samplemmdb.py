"""A small MaxMind DB made here, for the exit's self-test and the tests: the exit's nginx only reads a geoip2 block when there is a
database to open, so without one a block it refuses goes unseen. IPv4 only, 24-bit records, and only the types DB-IP Lite's fields
use (https://maxmind.github.io/MaxMind-DB/)."""
from __future__ import annotations

import ipaddress

MARKER = b'\xab\xcd\xefMaxMind.com'


def _control(kind: int, size: int) -> bytes:
    if size >= 285:
        raise ValueError('a sample holds only short values')
    n, more = (size, b'') if size < 29 else (29, bytes([size - 29]))
    return (bytes([kind << 5 | n]) if kind < 8 else bytes([n, kind - 7])) + more


def _uint(kind: int, value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    return _control(kind, len(raw)) + raw


def _encode(value) -> bytes:
    if isinstance(value, str):
        raw = value.encode()
        return _control(2, len(raw)) + raw
    if isinstance(value, int):
        return _uint(6, value)                                # uint32, as autonomous_system_number is
    if isinstance(value, dict):
        return _control(7, len(value)) + b''.join(_encode(k) + _encode(v) for k, v in value.items())
    raise TypeError(type(value).__name__)


def build(records: dict[str, dict], kind: str = 'sample') -> bytes:
    """The database that answers each network with its record, and nothing for any other address. The networks do not overlap."""
    nodes, data = [[None, None]], b''
    for net, record in records.items():
        n = ipaddress.IPv4Network(net)
        bits = f'{int(n.network_address):032b}'[:n.prefixlen]
        at = 0
        for bit in bits[:-1]:
            if nodes[at][int(bit)] is None:
                nodes.append([None, None])
                nodes[at][int(bit)] = len(nodes) - 1
            at = nodes[at][int(bit)]
        nodes[at][int(bits[-1])] = ('data', len(data))
        data += _encode(record)
    count = len(nodes)

    def pointer(v) -> bytes:
        return (count if v is None else count + 16 + v[1] if isinstance(v, tuple) else v).to_bytes(3, 'big')
    tree = b''.join(pointer(a) + pointer(b) for a, b in nodes)
    meta = {'node_count': _uint(6, count), 'record_size': _uint(5, 24), 'ip_version': _uint(5, 4), 'database_type': _encode(kind),
            'languages': _control(11, 0), 'binary_format_major_version': _uint(5, 2), 'binary_format_minor_version': _uint(5, 0),
            'build_epoch': _uint(9, 1), 'description': _encode({})}
    return tree + b'\x00' * 16 + data + MARKER + _control(7, len(meta)) + b''.join(_encode(k) + v for k, v in meta.items())


def country(records: dict[str, str]) -> bytes:
    """{network: country code} as DB-IP's country database holds it."""
    return build({net: {'country': {'iso_code': cc}} for net, cc in records.items()}, 'sample-country')


def asn(records: dict[str, tuple[int, str]]) -> bytes:
    """{network: (number, name)} as DB-IP's ASN database holds it."""
    return build({net: {'autonomous_system_number': n, 'autonomous_system_organization': org} for net, (n, org) in records.items()},
                 'sample-asn')
