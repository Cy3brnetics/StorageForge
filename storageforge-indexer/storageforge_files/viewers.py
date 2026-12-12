"""The viewer registry (the design's *Viewers and editors*): a file's type is decided by its first bytes; the name's extension only
narrows what the bytes allow (a .png that does not start with PNG's signature is not an image).

    detect(head, name) -> kind      one of KINDS
    VIEW[kind]                      how the page shows it: text, image, pdf, audio, video, hex
    INLINE[kind]                    the one Content-Type it may be served inline with; anything else is an attachment only

Phase 1 views only. Office documents are files (answer 9): hex and download.
"""
from __future__ import annotations

TEXT_MAX = 8 << 20                  # the text viewer takes at most this at once
SNIFF = 4096

SIGNATURES = [
    (b'\x89PNG\r\n\x1a\n', 'png'),
    (b'\xff\xd8\xff', 'jpeg'),
    (b'GIF87a', 'gif'),
    (b'GIF89a', 'gif'),
    (b'BM', 'bmp'),
    (b'\x00\x00\x01\x00', 'ico'),
    (b'%PDF-', 'pdf'),
    (b'ID3', 'mp3'),
    (b'OggS', 'ogg'),
    (b'fLaC', 'flac'),
    (b'\x1aE\xdf\xa3', 'webm'),
    (b'PK\x03\x04', 'zip'),
    (b'\x1f\x8b', 'gzip'),
    (b'\xfd7zXZ\x00', 'xz'),
    (b'(\xb5/\xfd', 'zstd'),
    (b'7z\xbc\xaf\x27\x1c', '7z'),
    (b'\x7fELF', 'elf'),
]
INLINE = {
    'png': 'image/png', 'jpeg': 'image/jpeg', 'gif': 'image/gif', 'bmp': 'image/bmp', 'ico': 'image/x-icon', 'webp': 'image/webp',
    'avif': 'image/avif', 'mp3': 'audio/mpeg', 'ogg': 'audio/ogg', 'flac': 'audio/flac', 'wav': 'audio/wav',
    'webm': 'video/webm', 'mp4': 'video/mp4',
}
# A PDF is a download in phase 1 (a recorded decision of the design): a browser's PDF viewer runs the file's own script, and a viewer of
# our own comes with the editors.
VIEW = {**{k: 'image' for k in ('png', 'jpeg', 'gif', 'bmp', 'ico', 'webp', 'avif')}, 'pdf': 'download',
        **{k: 'audio' for k in ('mp3', 'ogg', 'flac', 'wav')}, 'webm': 'video', 'mp4': 'video', 'text': 'text', 'svg': 'text',
        'html': 'text'}
OFFICE = ('.docx', '.xlsx', '.pptx', '.doc', '.xls', '.ppt', '.odt', '.ods', '.odp')
KINDS = tuple(sorted(set(VIEW) | {'zip', 'gzip', 'xz', 'zstd', '7z', 'elf', 'binary', 'empty'}))


def _riff(head: bytes) -> str | None:
    if head[:4] == b'RIFF' and len(head) >= 12:
        return {b'WEBP': 'webp', b'WAVE': 'wav'}.get(head[8:12])
    return None


def _iso(head: bytes, name: str) -> str | None:
    if len(head) >= 12 and head[4:8] == b'ftyp':
        brand = head[8:12]
        if brand in (b'avif', b'avis'):
            return 'avif'
        if brand[:3] in (b'iso', b'mp4', b'M4V', b'M4A', b'avc', b'dash') or brand in (b'isom', b'mp41', b'mp42'):
            return 'mp4'
    return None


def looks_text(head: bytes) -> bool:
    if not head:
        return True
    if head.startswith((b'\xef\xbb\xbf', b'\xff\xfe', b'\xfe\xff')):
        return True
    if b'\0' in head:
        return False
    try:
        head.decode('utf-8')
        return True
    except UnicodeDecodeError as exc:
        if exc.start >= len(head) - 3 and exc.reason in ('unexpected end of data',):
            return True                     # a character cut by the end of what was read
        # Latin-1 text: printable bytes and whitespace only
        return all(b >= 0x20 or b in (9, 10, 12, 13) for b in head) and sum(b >= 0x80 for b in head) < len(head) // 4


def detect(head: bytes, name: str = '') -> str:
    lower = (name or '').lower()
    if not head:
        return 'empty'
    for sig, kind in SIGNATURES:
        if head.startswith(sig):
            if kind == 'zip' and lower.endswith(OFFICE):
                return 'zip'                # an Office or OpenDocument file is a zip: hex and download (answer 9)
            return kind
    kind = _riff(head) or _iso(head, lower)
    if kind:
        return kind
    if looks_text(head):
        stripped = head.lstrip()[:256].lower()
        if lower.endswith('.svg') or stripped.startswith(b'<svg') or (stripped.startswith(b'<?xml') and b'<svg' in head.lower()):
            return 'svg'
        if lower.endswith(('.html', '.htm')) or stripped.startswith((b'<!doctype html', b'<html')):
            return 'html'
        return 'text'
    return 'binary'


def describe(kind: str) -> dict:
    return {'kind': kind, 'view': VIEW.get(kind, 'hex'), 'inline': kind in INLINE}
