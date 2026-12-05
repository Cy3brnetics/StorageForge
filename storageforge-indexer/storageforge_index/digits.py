"""A number in what another machine printed: ASCII digits, as many as the field can mean.

str.isdigit() also takes '²' and other scripts' digits, and int() refuses '²' and anything past 4300 digits, so a field read with
isdigit() and then int() lets a host's scan raise instead of being recorded. Each such field is read here, by a bounded fullmatch,
and one beyond its bound reads as the field's unknown, never raised. A leaf module: it imports nothing of StorageForge's.
"""
from __future__ import annotations

import re

SMALL = re.compile(r'[0-9]{1,3}')       # a code or a level: an HTTP status, an NTP stratum
PORT = re.compile(r'[0-9]{1,5}')        # a TCP or UDP port
TIME = re.compile(r'[0-9]{1,12}')       # seconds since 1970: twelve digits reach far past any clock
COUNT = re.compile(r'[0-9]{1,12}')      # how many of something: addresses, connections, files, cores
SIZE = re.compile(r'[0-9]{1,18}')       # a size in bytes, KiB or MiB: eighteen digits stay under 2^63
DECIMAL = re.compile(r'[-+]?[0-9]{1,12}(?:\.[0-9]{1,9})?')    # a signed decimal such as an offset in seconds: never nan, inf or 1_000


def read(text, pattern: re.Pattern, unknown=None):
    """text as an int when the whole of it is what pattern allows, else unknown."""
    return int(text) if isinstance(text, str) and pattern.fullmatch(text) else unknown


def number(v, pattern: re.Pattern, unknown=None):
    """A whole-number field of a JSON or YAML document another machine printed: an int that is not a bool, or text, whose ASCII digits
    pattern takes whole, else unknown. The bound is the one the field has as text, so a count of 41 digits, true, a float or a
    negative number reads as unknown, never raised (hostdoc reads the document)."""
    if isinstance(v, int) and not isinstance(v, bool):
        v = str(v) if 0 <= v < 1 << 64 else None            # past 64 bits no pattern here takes it, and str() of 5000 digits raises
    return read(v, pattern, unknown)


def decimal(text, unknown=None):
    """text as a float when the whole of it is a bounded ASCII decimal, else unknown. float() alone takes 'nan', 'inf', '1_000' and
    other scripts' digits, and a NaN or an infinity a route then returns is JSON no browser parses."""
    return float(text) if isinstance(text, str) and DECIMAL.fullmatch(text) else unknown
