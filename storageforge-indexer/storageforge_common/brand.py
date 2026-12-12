"""White-label (the owner's decision of 2026-12-12): once installed, the page shows no product's name or logo, only the operator's.

    display_name   the settings' display name; none by default. With none, the page has no brand slot at all: the layout closes
                   up and the tab title is the page's own name ("Nodes", "Plans")
    logo           a PNG; none by default, and then no image
    favicon        a PNG or an ICO; none by default, and then a transparent one

A service keeps them where it keeps its settings; get and set_ take that service's own get_setting and set_setting. The sign-in portal (Authelia) takes the same logo and favicon through its
server.asset_path folder, with transparent images when none is set, and the display name as the issuer of its one-time codes.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import struct
import zlib
from pathlib import Path

from . import keyfiles

MAX_IMAGE = 256 * 1024
MAX_NAME = 60
PNG_MAGIC = b'\x89PNG\r\n\x1a\n'
ICO_MAGIC = b'\x00\x00\x01\x00'


class BrandError(ValueError):
    pass


def transparent_png(size: int = 1) -> bytes:
    """A fully transparent PNG, size by size pixels."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
    raw = b''.join(b'\x00' + bytes(4 * size) for _ in range(size))
    return (PNG_MAGIC + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b''))


def ico_of_png(png: bytes) -> bytes:
    """An ICO holding one PNG image, as every browser reads."""
    w, h = struct.unpack('>II', png[16:24])
    return ICO_MAGIC + struct.pack('<H', 1) + struct.pack('<BBBBHHII', w % 256, h % 256, 0, 0, 1, 32, len(png), 22) + png


def check_name(name) -> str:
    if not isinstance(name, str) or len(name) > MAX_NAME or any(not ch.isprintable() for ch in name):
        raise BrandError(f'a display name is at most {MAX_NAME} printable characters')
    return name.strip()


def check_image(data: bytes, what: str, ico: bool = False) -> bytes:
    if len(data) > MAX_IMAGE:
        raise BrandError(f'the {what} is at most {MAX_IMAGE // 1024} KiB')
    if data and not (data.startswith(PNG_MAGIC) or ico and data.startswith(ICO_MAGIC)):
        raise BrandError(f'the {what} is a PNG{" or an ICO" if ico else ""}')
    return data


def decode(text, what: str, ico: bool = False) -> bytes:
    """An image sent as base64 (empty clears it)."""
    try:
        data = base64.b64decode(str(text or ''), validate=True)
    except (binascii.Error, ValueError):
        raise BrandError(f'the {what} is not base64') from None
    return check_image(data, what, ico)


def get(get_setting) -> dict:
    """The brand from a service's settings: get_setting(key) -> str | None."""
    logo = base64.b64decode(get_setting('brand_logo') or '')
    favicon = base64.b64decode(get_setting('brand_favicon') or '')
    return {'display_name': get_setting('brand_name') or '', 'logo': logo, 'favicon': favicon}


def public(b: dict) -> dict:
    return {'display_name': b['display_name'], 'logo': bool(b['logo']), 'favicon': bool(b['favicon'])}


def set_(set_setting, display_name=None, logo: bytes | None = None, favicon: bytes | None = None) -> None:
    """set_setting(key, value). None leaves a value as it is; '' or b'' clears it."""
    if display_name is not None:
        set_setting('brand_name', check_name(display_name))
    if logo is not None:
        set_setting('brand_logo', base64.b64encode(check_image(logo, 'logo')).decode())
    if favicon is not None:
        set_setting('brand_favicon', base64.b64encode(check_image(favicon, 'favicon', ico=True)).decode())


def write_portal_assets(b: dict, folder) -> None:
    """The sign-in portal's logo.png and favicon.ico (Authelia's server.asset_path) from a brand (get()): the operator's, or
    transparent ones."""
    folder = Path(folder)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    logo = b['logo'] or transparent_png(1)
    fav = b['favicon'] or b''
    if not fav:
        fav = ico_of_png(transparent_png(16))
    elif fav.startswith(PNG_MAGIC):
        fav = ico_of_png(fav)
    for name, data in (('logo.png', logo), ('favicon.ico', fav)):
        tmp = folder / f'.{name}.{os.urandom(4).hex()}'
        keyfiles.write_private(tmp, data)
        os.replace(tmp, folder / name)


def fingerprint_of(data: bytes) -> str:
    return f'{hashlib.sha256(data).hexdigest()[:12]}… ({len(data)} bytes)' if data else 'none'

