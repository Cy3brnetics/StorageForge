"""The operator's own name, logo and tab icon (white label, decided 2026-12-12). Once installed, the web UI carries no product name: an
admin may give the install a display name for their lab or company, and an optional logo and favicon, and the pages show those. With no
name set there is no placeholder: the brand slot is left out of the page and the tab title is the page's own name.

Kept in settings under one key, so a backup carries it. The page HTML is static; page() writes the name into <title>, into
<meta name="sf-brand"> for the scripts (kernel.js sfDocTitle, chrome.js), into the sign-in pages' brand slot (<!--sf:brand-->) and points
the icon link at the operator's favicon. A logo's URL goes in <meta name="sf-brand-logo">. public() is all the sign-in page may know:
the name and the URLs of the two images.

An uploaded SVG is parsed and written out again from an allowlist of shapes, paints and gradients: no script, no style, no foreign
content, no link out of the document. It is also served with a CSP that runs nothing (ASSET_HEADERS), so a logo opened on its own is inert
even if the allowlist missed something."""
from __future__ import annotations

import base64
import binascii
import hashlib
import html
import re
import struct
import xml.etree.ElementTree as ET
from pathlib import Path

from flask import Response

from .alerts import get_setting, set_setting
from .db import Conn

KEY = 'branding'
MAX_NAME = 64
MAX_LOGO = 256 << 10              # bytes of image, before base64
MAX_ICON = 64 << 10
MAX_SIDE = 4096                   # pixels a PNG may have on a side
MAX_BODY = 1 << 20                # the save route's JSON: both images in base64, and the name
KINDS = {'logo': MAX_LOGO, 'favicon': MAX_ICON}
TYPES = ('image/svg+xml', 'image/png')
SEP = ' · '

# A logo is an image, never a document: even opened on its own it may run nothing, load nothing and be framed by nothing.
ASSET_HEADERS = {
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Content-Disposition': 'inline',
    'Cross-Origin-Resource-Policy': 'same-origin',
}

# ── SVG: written out again from an allowlist ─────────────────────────
SVG_NS = 'http://www.w3.org/2000/svg'
XLINK_NS = 'http://www.w3.org/1999/xlink'
SVG_ELEMENTS = frozenset({
    'svg', 'g', 'defs', 'title', 'desc', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon', 'text', 'tspan',
    'linearGradient', 'radialGradient', 'stop', 'clipPath', 'mask', 'symbol', 'use',
})
SVG_ATTRS = frozenset({
    'id', 'viewBox', 'width', 'height', 'x', 'y', 'x1', 'y1', 'x2', 'y2', 'cx', 'cy', 'r', 'rx', 'ry', 'fx', 'fy', 'd', 'points',
    'transform', 'preserveAspectRatio', 'version', 'opacity', 'fill', 'fill-opacity', 'fill-rule', 'clip-rule', 'clip-path', 'mask',
    'stroke', 'stroke-width', 'stroke-opacity', 'stroke-linecap', 'stroke-linejoin', 'stroke-miterlimit', 'stroke-dasharray',
    'stroke-dashoffset', 'offset', 'stop-color', 'stop-opacity', 'gradientUnits', 'gradientTransform', 'spreadMethod', 'clipPathUnits',
    'maskUnits', 'maskContentUnits', 'font-family', 'font-size', 'font-weight', 'font-style', 'text-anchor', 'dominant-baseline',
    'letter-spacing', 'dx', 'dy', 'color', 'display', 'visibility', 'vector-effect', 'shape-rendering',
})
# url(#id) is the only url() a paint may use; anything else could fetch, and a scheme could run
_BAD_VALUE = re.compile(r'url\s*\(\s*(?!["\']?#)|javascript:|data:|expression\s*\(|@import', re.I)


def sanitize_svg(data: bytes) -> bytes:
    """The SVG written out again with only allowlisted elements and attributes. ValueError for what cannot be read as one."""
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('an SVG logo must be UTF-8 text') from None
    if re.search(r'<!\s*(DOCTYPE|ENTITY)', text, re.I):
        raise ValueError('an SVG logo may not have a DOCTYPE or entities')
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f'the SVG could not be read: {exc}') from None
    if root.tag != f'{{{SVG_NS}}}svg':
        raise ValueError('the file is not an SVG image (its root must be <svg> in the SVG namespace)')
    clean = _copy(root)
    ET.register_namespace('', SVG_NS)
    ET.register_namespace('xlink', XLINK_NS)
    return ET.tostring(clean, encoding='utf-8', xml_declaration=False)


def _copy(el: ET.Element) -> ET.Element:
    out = ET.Element(el.tag)
    for k, v in el.attrib.items():
        name = k
        if k.startswith('{'):
            ns, _, name = k[1:].partition('}')
            if ns == XLINK_NS and name == 'href':
                name = 'href'
            else:
                continue                       # xml:space, sodipodi:*, inkscape:* and the rest of the world
        if name == 'href':
            if re.fullmatch(r'#[A-Za-z_][\w.-]*', v.strip()):
                out.set(k, v.strip())          # a reference inside the document, for <use> and gradients
            continue
        if name in SVG_ATTRS and not _BAD_VALUE.search(v):
            out.set(k, v)
    out.text = el.text if el.tag in (f'{{{SVG_NS}}}{t}' for t in ('title', 'desc', 'text', 'tspan')) else None
    for kid in el:
        if kid.tag.startswith(f'{{{SVG_NS}}}') and kid.tag.split('}', 1)[1] in SVG_ELEMENTS:
            copied = _copy(kid)
            copied.tail = kid.tail if kid.tag == f'{{{SVG_NS}}}tspan' else None      # the words after a <tspan> inside a <text>
            out.append(copied)
    return out


def png_size(data: bytes) -> tuple[int, int]:
    """A PNG's width and height from its header. ValueError for anything else."""
    if len(data) < 33 or data[:8] != b'\x89PNG\r\n\x1a\n' or data[12:16] != b'IHDR':
        raise ValueError('the file is not a PNG image')
    w, h = struct.unpack('>II', data[16:24])
    if not (0 < w <= MAX_SIDE and 0 < h <= MAX_SIDE):
        raise ValueError(f'a PNG may be at most {MAX_SIDE} pixels on a side')
    return w, h


def clean_image(kind: str, value) -> dict:
    """{'type', 'data' (base64), 'sha'} from what the browser sent: {'type': 'image/png' | 'image/svg+xml', 'data': base64}."""
    if not isinstance(value, dict):
        raise ValueError(f'the {kind} is {{"type", "data"}}, or null to remove it')
    ctype, raw = str(value.get('type') or ''), value.get('data')
    if ctype not in TYPES:
        raise ValueError(f'the {kind} must be an SVG or PNG image')
    try:
        data = base64.b64decode(str(raw or ''), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f'the {kind} is not base64') from None
    if not data:
        raise ValueError(f'the {kind} is empty')
    if len(data) > KINDS[kind]:
        raise ValueError(f'the {kind} may be at most {KINDS[kind] >> 10} KiB')
    if ctype == 'image/png':
        png_size(data)
    else:
        data = sanitize_svg(data)
    return {'type': ctype, 'data': base64.b64encode(data).decode('ascii'), 'sha': hashlib.sha256(data).hexdigest()[:16]}


def clean_name(value) -> str | None:
    name = ' '.join(str(value or '').split())
    if len(name) > MAX_NAME:
        raise ValueError(f'the display name is at most {MAX_NAME} characters')
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ValueError('the display name may not hold control characters')
    return name or None


# ── stored and shown ─────────────────────────────────────────────────
def get(conn: Conn) -> dict:
    v = get_setting(conn, KEY)
    v = v if isinstance(v, dict) else {}
    return {'name': v.get('name') or None, 'logo': v.get('logo') or None, 'favicon': v.get('favicon') or None}


def name(conn: Conn) -> str | None:
    return get(conn)['name']


def public(conn: Conn, stored: dict | None = None) -> dict:
    """What anyone may read, signed in or not: the name and where the two images are. Nothing else about the install."""
    b = stored or get(conn)
    url = lambda kind: f'/branding/{kind}?v={b[kind]["sha"]}' if b[kind] else None      # noqa: E731  a new image gets a new URL
    return {'name': b['name'], 'logo': url('logo'), 'favicon': url('favicon'),
            'logo_type': b['logo']['type'] if b['logo'] else None, 'favicon_type': b['favicon']['type'] if b['favicon'] else None}


def save(conn: Conn, body: dict, actor: str) -> dict:
    """body: {'name'?, 'logo'?, 'favicon'?}. A key left out keeps what is there; null or '' removes it."""
    cur = get(conn)
    unknown = set(body) - {'name', 'logo', 'favicon'}
    if unknown:
        raise ValueError(f'unknown field: {", ".join(sorted(unknown))}')
    if 'name' in body:
        cur['name'] = clean_name(body['name'])
    for kind in KINDS:
        if kind in body:
            cur[kind] = clean_image(kind, body[kind]) if body[kind] else None
    set_setting(conn, KEY, cur, actor)
    return public(conn, cur)


def asset(conn: Conn, kind: str) -> tuple[bytes, str] | None:
    img = get(conn).get(kind)
    return (base64.b64decode(img['data']), img['type']) if img else None


def title(conn: Conn | None, *parts: str) -> str:
    """Parts and then the name, joined as a tab title is: 'Test alert · Lab' or just 'Test alert'."""
    named = name(conn) if conn is not None else None
    return SEP.join(p for p in (*parts, named) if p)


# ── the pages ────────────────────────────────────────────────────────
_TITLE = re.compile(r'<title([^>]*)>(.*?)</title>', re.S)
_ICON = '<link rel="icon" href="/favicon.svg" type="image/svg+xml">'
BRAND_SLOT = '<!--sf:brand-->'


def render(page: str, brand: dict) -> str:
    """A static page with the operator's name, logo and icon in it; with none set, the page as it is and the slot taken out."""
    pub = public(None, brand)
    named = brand.get('name')
    esc = html.escape(named or '', quote=True)
    metas = (f'\n<meta name="sf-brand" content="{esc}">' if named else '') + (f'\n<meta name="sf-brand-logo" content="{pub["logo"]}">' if pub['logo'] else '')
    page = page.replace('<meta charset="utf-8">', f'<meta charset="utf-8">{metas}', 1)
    if named:
        page = _TITLE.sub(lambda m: f'<title{m[1]}>{m[2]}{SEP}{esc}</title>' if m[2] else f'<title{m[1]}>{esc}</title>', page, count=1)
    if pub['favicon']:
        page = page.replace(_ICON, f'<link rel="icon" href="{pub["favicon"]}" type="{pub["favicon_type"]}">')
    slot = ''
    if named or pub['logo']:
        logo = f'<img class="brand-logo" src="{pub["logo"]}" alt="">' if pub['logo'] else ''
        slot = f'<div class="brand">{logo}{f"<b>{esc}</b>" if named else ""}</div>'
    return page.replace(BRAND_SLOT, slot)


def page(static: Path, filename: str, conn: Conn) -> Response:
    text = (static / filename).read_text(encoding='utf-8')
    resp = Response(render(text, get(conn)), mimetype='text/html')
    resp.headers['Cache-Control'] = 'no-store'      # never kept for the back button after signing out
    return resp


# ── the open-source licences, shown in the app without the product's name ──
NOTICES = Path(__file__).with_name('notices')


def _neutral(text: str) -> str:
    text = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', text)                  # links to the repository: their words only
    text = text.replace('`storageforge-indexer/`', 'the source tree').replace('storageforge-indexer/', '')
    text = re.sub(r'(^|[.:]\s+|#+\s+)StorageForge\b', lambda m: f'{m[1]}This software', text, flags=re.M)
    text = re.sub(r'(How|of|not part of) StorageForge\b', r'\1 this software', text)
    return re.sub(r'\bStorageForge\b', 'this software', text)


def licences() -> dict:
    """The Apache licence this software is under, and the third-party notices, as text."""
    return {'licence': (NOTICES / 'LICENSE').read_text(encoding='utf-8'),
            'third_party': _neutral((NOTICES / 'THIRD_PARTY_NOTICES.md').read_text(encoding='utf-8'))}
