#!/usr/bin/env python3
"""The interface's string catalogs (docs/translating.md). Standard library only. Run from storageforge-indexer.

  python tools/i18n.py bundle                 write static/locales/*.json into static/locales.js, with the en-XA pseudo-locale
  python tools/i18n.py check                  exit 1 when static/locales.js is not what bundle would write
  python tools/i18n.py untranslated           the strings still written into the markup and scripts, counted per file
  python tools/i18n.py untranslated --list    the same, with each string and its line, to hand a file to a translator
  python tools/i18n.py untranslated --json    the same as JSON

untranslated is a heuristic: it reads text between tags and the title, aria-label, placeholder and alt attributes of the pages, and the
string literals of the scripts that look like words a person reads (not ids, classes, paths, URLs, keys or markup). Expect some noise either
way; it is for splitting the remaining work, not a gate.
"""
import argparse
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / 'storageforge_index' / 'static'
LOCALES = STATIC / 'locales'
BUNDLE = STATIC / 'locales.js'
VENDORED = {'xterm.js', 'addon-fit.js', 'locales.js'}
PSEUDO = 'en-XA'
SKIP_FILES = {'i18n.js'}


# ── bundle ─────────────────────────────────────────────────────────────
_ACCENT = str.maketrans('aceinosuyACEINOSUY', 'àçéîñöšûýÀÇÉÎÑÖŠÛÝ')


def pseudo(text: str) -> str:
    """Accented and a third longer, with {params} kept: text that is not extracted stays plain and stands out, and long words show where a
    layout is too tight for German."""
    parts = re.split(r'(\{\w+\})', text)
    out = ''.join(p if re.fullmatch(r'\{\w+\}', p) else p.translate(_ACCENT) for p in parts)
    return f'[{out}{"·" * max(1, len(text) // 3)}]'


def catalogs() -> dict:
    found = {}
    for path in sorted(LOCALES.glob('*.json')):
        data = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data, dict) or not all(isinstance(v, (str, dict)) for v in data.values()):
            raise SystemExit(f'{path}: a catalog is one JSON object of "key": "text"')
        found[path.stem] = data
    if 'en' not in found:
        raise SystemExit(f'{LOCALES}/en.json is missing: English is the source of every key')
    found[PSEUDO] = {'_meta': {'name': 'Pseudo (testing)', 'pseudo': True},
                     **{k: pseudo(v) for k, v in found['en'].items() if isinstance(v, str)}}
    return found


def bundle_text() -> str:
    body = json.dumps(catalogs(), ensure_ascii=False, indent=1, sort_keys=True)
    return ("'use strict';\n/* Written by `python tools/i18n.py bundle` from static/locales/*.json: edit those, not this file. */\n"
            f'// eslint-disable-next-line no-unused-vars\nconst SF_LOCALES = {body};\n')


# never translated (docs/translating.md): the product name, identifiers in capitals such as MOUNTED_AT, and the names of tools and protocols
KEEP = {'StorageForge', 'use strict', 'Content-Type', 'ZFS', 'LVM', 'mdadm', 'btrfs', 'SMB', 'NFS', 'NFSv3', 'NFSv4', 'NFSv4.2', 'WebDAV', 'Rclone',
        'GlusterFS', 'Ceph', 'NVMe', 'rsync', 'Ansible', 'Git', 'SSH', 'iSCSI', 'LUKS', 'Docker', 'Podman', 'systemd', 'cron', 'nmap'}


def keep_as_is(text: str) -> bool:
    text = text.strip()
    return text in KEEP or bool(re.fullmatch(r'[A-Z0-9_]{2,}', text))


# ── untranslated ──────────────────────────────────────────────────────
WORDY = re.compile(r'[A-Za-z]{2,}')
TEXT_ATTRS = ('title', 'aria-label', 'placeholder', 'alt')


class _HtmlStrings(HTMLParser):
    SKIP = {'script', 'style', 'pre', 'code', 'svg', 'kbd'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.found = [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        covered = {p.split(':')[0].strip() for p in (a.get('data-i18n-attr') or '').split(';') if ':' in p}
        for name in TEXT_ATTRS:
            v = a.get(name)
            if v and WORDY.search(v) and not keep_as_is(v) and name not in covered and not (name == 'aria-label' and v == a.get('title') and 'title' in covered):
                self.found.append((self.getpos()[0], f'{name}="{v}"'))
        if tag not in ('br', 'hr', 'img', 'input', 'meta', 'link', 'source', 'path', 'circle', 'rect'):
            self.stack.append((tag, 'data-i18n' in a))

    def handle_endtag(self, tag):
        while self.stack:
            if self.stack.pop()[0] == tag:
                break

    def handle_data(self, data):
        text = ' '.join(data.split())
        if not text or not WORDY.search(text) or not self.stack:
            return
        tag, extracted = self.stack[-1]
        if extracted or keep_as_is(text) or any(t in self.SKIP for t, _ in self.stack):
            return
        self.found.append((self.getpos()[0], text))


def html_strings(path: Path) -> list:
    p = _HtmlStrings()
    p.feed(path.read_text(encoding='utf-8'))
    return p.found


def strip_comments(text: str) -> str:
    """Comments out, line numbers kept."""
    text = re.sub(r'/\*.*?\*/', lambda m: '\n' * m.group(0).count('\n'), text, flags=re.S)
    return re.sub(r'(?m)^\s*//.*$|(?<=[;{}\s])//[^\n\'"`]*$', '', text)


LITERAL = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`(?:[^`\\]|\\.)*`", re.S)
# what comes just before a literal that is code, not words: class names, selectors, ids, events, keys, roles, types, URLs, the key of t()
NOT_WORDS_BEFORE = re.compile(
    r'(?:\bclass(?:Name)?\s*[:=]|classList\.\w+\(|querySelector(?:All)?\(|getElementById\(|closest\(|matches\(|addEventListener\(|'
    r'removeEventListener\(|dataset\.\w+\s*={1,3}|getAttribute\(|setAttribute\(|removeAttribute\(|toggleAttribute\(|hasAttribute\(|'
    r'\b(?:id|type|role|name|method|key|href|src|action|mode|kind|sub|tab|value|for|rel|target|autocomplete|inputmode|state|level)\s*:|'
    r'\bt\(|sfIcon\(|sfPageIcon\(|getItem\(|setItem\(|sfStash\(|sfRecall\(|createElement(?:NS)?\(|api\(|getJSON\(|postJSON\(|'
    r'new CustomEvent\(|dispatchEvent\(|\.startsWith\(|\.endsWith\(|\.includes\(|\.split\(|\.join\(|\.replace\(|===?|!==?|case)\s*$')


def looks_like_words(s: str) -> bool:
    s = re.sub(r'\$\{[^}]*\}', ' ', s).strip()
    if not WORDY.search(s) or s.startswith(('/', '#', '.', 'http', 'data:', '<', 'M', 'm ')) and not re.match(r'[A-Z][a-z]+ ', s):
        return False
    if re.search(r'<[a-z/]', s) or re.fullmatch(r'[\w.:/-]+\.(?:js|css|svg|json|sh|yml|yaml|conf|py)', s):
        return False
    if re.fullmatch(r'[a-z0-9_.:\-\[\]=@*]+', s):                     # one lowercase token: an id, key, class, event or field name
        return False
    if re.fullmatch(r'(?:[a-z0-9_-]+\s+)+[a-z0-9_-]+', s) and len(s.split()) <= 4 and re.search(r'-|\b(?:sm|btn|pri|ghost|muted|small|row|wrap|stack|mono|on|off)\b', s):
        return False                                                  # a list of class names
    if re.fullmatch(r'[A-Z0-9_]+', s) or re.fullmatch(r'[\d\s.,:%+-]+\w{0,3}', s):
        return False                                                  # a constant name, a number with a unit
    return bool(re.search(r'[A-Z][a-z]|[a-z]{2,}\s+[a-z]{2,}|[a-z][.:!?]$', s))


def js_strings(path: Path) -> list:
    text = strip_comments(path.read_text(encoding='utf-8'))
    found = []
    for m in LITERAL.finditer(text):
        body = m.group(0)[1:-1]
        if NOT_WORDS_BEFORE.search(text[max(0, m.start() - 60):m.start()]):
            continue
        if looks_like_words(body) and not keep_as_is(body):
            found.append((text.count('\n', 0, m.start()) + 1, ' '.join(body.split())[:160]))
    return found


def untranslated() -> dict:
    report = {}
    for path in sorted(STATIC.glob('*.html')):
        report[path.name] = html_strings(path)
    for path in sorted(STATIC.glob('*.js')):
        if path.name not in VENDORED | SKIP_FILES:
            report[path.name] = js_strings(path)
    return {k: v for k, v in report.items() if v}


# ── extract (markup) ───────────────────────────────────────────────────
# an element that holds only text, and is not one whose text is code or a command
PURE = re.compile(r'<(?P<tag>[a-z][a-z0-9]*)(?P<attrs>(?:\s+[^<>]*?)?)>(?P<text>[^<>]*?)</(?P=tag)>', re.S)
ATTR = re.compile(r'\s(?P<name>title|aria-label|placeholder|alt)="(?P<value>[^"]*)"')
NEVER = {'pre', 'code', 'kbd', 'script', 'style', 'samp', 'var'}


def slug(text: str) -> str:
    words = re.findall(r'[a-z0-9]+', text.lower())
    return '_'.join(words[:5]) or 'x'


def extract_html(path: Path, prefix: str) -> int:
    """Marks every text-only element and every text attribute of a page with data-i18n / data-i18n-attr, and adds the English to en.json
    under prefix.<slug>. The same English under the same prefix shares a key. Elements already marked are left alone, so it can run again."""
    from html import unescape
    en_path = LOCALES / 'en.json'
    en = json.loads(en_path.read_text(encoding='utf-8'))
    by_text = {v: k for k, v in en.items() if isinstance(v, str) and k.startswith(prefix + '.')}
    added = 0

    def key_for(text: str) -> str:
        nonlocal added
        if text in by_text:
            return by_text[text]
        base = f'{prefix}.{slug(text)}'
        key, n = base, 2
        while key in en and en[key] != text:
            key, n = f'{base}_{n}', n + 1
        en[key] = text
        by_text[text] = key
        added += 1
        return key

    def attrs_with_keys(attrs: str) -> str:
        if 'data-i18n-attr=' in attrs:
            return attrs
        pairs = []
        for m in ATTR.finditer(attrs):
            value = unescape(m.group('value'))
            if WORDY.search(value) and not keep_as_is(value):
                pairs.append(f"{m.group('name')}:{key_for(value)}")
        return f'{attrs} data-i18n-attr="{";".join(pairs)}"' if pairs else attrs

    html = path.read_text(encoding='utf-8')
    # 1. text-only elements: their text and their attributes
    def pure(m):
        tag, attrs, raw = m.group('tag'), m.group('attrs'), m.group('text')
        text = ' '.join(unescape(raw).split())
        if tag in NEVER or keep_as_is(text):
            return m.group(0)
        attrs = attrs_with_keys(attrs)
        if text and WORDY.search(text) and 'data-i18n=' not in attrs and not keep_as_is(text):
            attrs = f'{attrs} data-i18n="{key_for(text)}"'
        return f'<{tag}{attrs}>{raw}</{tag}>'
    html = PURE.sub(pure, html)
    # 2. the attributes of every other opening tag
    def opening(m):
        tag, attrs = m.group(1), m.group(2)
        return m.group(0) if tag in NEVER else f'<{tag}{attrs_with_keys(attrs)}{m.group(3)}>'
    html = re.sub(r'<([a-z][a-z0-9]*)(\s[^<>]*?)(/?)>', opening, html)
    path.write_text(html, encoding='utf-8')
    en_path.write_text(json.dumps(en, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return added


def extracted_count() -> int:
    return sum(1 for k in json.loads((LOCALES / 'en.json').read_text(encoding='utf-8')) if not k.startswith('_'))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('bundle')
    sub.add_parser('check')
    x = sub.add_parser('extract', help='mark the text of a page with data-i18n and add it to en.json')
    x.add_argument('page', help='a page in static/, e.g. search.html')
    x.add_argument('--prefix', required=True, help='the first part of each new key, e.g. search')
    u = sub.add_parser('untranslated')
    u.add_argument('--list', action='store_true')
    u.add_argument('--json', action='store_true')
    args = ap.parse_args(argv)

    if args.cmd == 'bundle':
        BUNDLE.write_text(bundle_text(), encoding='utf-8')
        print(f'wrote {BUNDLE.relative_to(ROOT)}')
        return 0
    if args.cmd == 'extract':
        n = extract_html(STATIC / args.page, args.prefix)
        print(f'{args.page}: {n} new keys in locales/en.json; now run: python tools/i18n.py bundle')
        return 0
    if args.cmd == 'check':
        if not BUNDLE.exists() or BUNDLE.read_text(encoding='utf-8') != bundle_text():
            print('static/locales.js is out of date: run python tools/i18n.py bundle', file=sys.stderr)
            return 1
        print('static/locales.js matches static/locales/*.json')
        return 0
    report = untranslated()
    if args.json:
        print(json.dumps({f: [{'line': ln, 'text': s} for ln, s in v] for f, v in report.items()}, indent=1, ensure_ascii=False))
        return 0
    total = sum(len(v) for v in report.values())
    print(f'Hard-coded UI strings not yet extracted: {total} in {len(report)} files ({extracted_count()} keys already in en.json)\n')
    print(f'{"count":>6}  file')
    for name, items in sorted(report.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print(f'{len(items):>6}  {name}')
    if args.list:
        for name, items in sorted(report.items()):
            print(f'\n## {name} ({len(items)})')
            for ln, s in items:
                print(f'{ln:>6}  {s}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
