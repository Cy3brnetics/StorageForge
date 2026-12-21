"""The interface's string catalogs (docs/translating.md), read as text, with no browser.

English is the source: static/locales/en.json holds every key, and the markup and scripts keep their English. These tests fail when the
English catalog no longer says what the markup says (in English the page is never rewritten, so a drift would only show in another
language), when a script asks for a key English does not have, when a translation drops or invents a {placeholder}, and when
static/locales.js was not written again after a catalog changed."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import importlib.util
import json
import re
import unittest
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / 'storageforge_index' / 'static'
LOCALES = STATIC / 'locales'
EN = json.loads((LOCALES / 'en.json').read_text(encoding='utf-8'))
PLACEHOLDER = re.compile(r'\{(\w+)\}')


def tool():
    spec = importlib.util.spec_from_file_location('sf_i18n_tool', ROOT / 'tools' / 'i18n.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Marked(HTMLParser):
    """Each element marked data-i18n with its text, and each data-i18n-attr pair with the attribute's value."""
    VOID = {'br', 'hr', 'img', 'input', 'meta', 'link', 'source', 'path', 'circle', 'rect', 'col', 'wbr'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.open, self.texts, self.attrs = [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for pair in (a.get('data-i18n-attr') or '').split(';'):
            if ':' in pair:
                name, key = (s.strip() for s in pair.split(':', 1))
                self.attrs.append((self.getpos()[0], key, name, a.get(name)))
        if self.open:
            self.open[-1][3] = True                          # a child element: a marked element must hold only text
        if tag not in self.VOID:
            self.open.append([tag, a.get('data-i18n'), [], False, self.getpos()[0]])

    def handle_endtag(self, tag):
        while self.open:
            name, key, text, has_child, line = self.open.pop()
            if key:
                self.texts.append((line, key, ' '.join(''.join(text).split()), has_child))
            if name == tag:
                break

    def handle_data(self, data):
        if self.open:
            self.open[-1][2].append(data)


def pages():
    return sorted(STATIC.glob('*.html'))


def scripts():
    return sorted(p for p in STATIC.glob('*.js') if p.name not in {'xterm.js', 'addon-fit.js', 'locales.js'})


class Catalogs(unittest.TestCase):
    def test_every_catalog_is_one_object_of_text_with_its_own_name(self):
        for path in sorted(LOCALES.glob('*.json')):
            data = json.loads(path.read_text(encoding='utf-8'))
            self.assertIsInstance(data, dict, path.name)
            self.assertTrue(data.get('_meta', {}).get('name'), f'{path.name}: _meta.name is the language named in itself, for the switcher')
            for key, value in data.items():
                if not key.startswith('_'):
                    self.assertIsInstance(value, str, f'{path.name}: {key}')

    def test_a_translation_keeps_the_placeholders_of_the_english(self):
        for path in sorted(LOCALES.glob('*.json')):
            if path.stem == 'en':
                continue
            for key, value in json.loads(path.read_text(encoding='utf-8')).items():
                if key.startswith('_'):
                    continue
                self.assertIn(key, EN, f'{path.name}: {key} is not a key of en.json (renamed or removed?)')
                self.assertEqual(set(PLACEHOLDER.findall(value)), set(PLACEHOLDER.findall(EN[key])), f'{path.name}: {key}')

    def test_the_bundle_is_written_from_the_catalogs(self):
        self.assertEqual((STATIC / 'locales.js').read_text(encoding='utf-8'), tool().bundle_text(),
                         'static/locales.js is out of date: run python tools/i18n.py bundle')

    def test_the_pseudo_locale_keeps_every_placeholder(self):
        mod = tool()
        for key, value in EN.items():
            if isinstance(value, str):
                self.assertEqual(set(PLACEHOLDER.findall(mod.pseudo(value))), set(PLACEHOLDER.findall(value)), key)


class Markup(unittest.TestCase):
    def test_the_english_catalog_says_what_the_markup_says(self):
        for page in pages():
            p = _Marked()
            p.feed(page.read_text(encoding='utf-8'))
            for line, key, text, has_child in p.texts:
                self.assertFalse(has_child, f'{page.name}:{line}: {key} marks an element with children; mark the text-only child instead')
                self.assertIn(key, EN, f'{page.name}:{line}: {key} is not in en.json')
                self.assertEqual(EN[key], text, f'{page.name}:{line}: {key}')
            for line, key, name, value in p.attrs:
                self.assertIsNotNone(value, f'{page.name}:{line}: data-i18n-attr names {name}, which the element does not have')
                self.assertIn(key, EN, f'{page.name}:{line}: {key} is not in en.json')
                self.assertEqual(EN[key], unescape(value), f'{page.name}:{line}: {key} ({name})')

    def test_every_page_with_the_chrome_loads_the_catalogs_first(self):
        for page in pages():
            html = page.read_text(encoding='utf-8')
            srcs = re.findall(r'<script src="(/[^"]+)"', html)
            if '/chrome.js' not in srcs:
                continue
            self.assertEqual(srcs[:3], ['/locales.js', '/i18n.js', '/session.js'], f'{page.name}: the catalogs, then i18n.js, then the session guard')
            self.assertRegex(html, r'<html lang="en">', page.name)


class Scripts(unittest.TestCase):
    def test_every_key_a_script_asks_for_is_in_english(self):
        missing = []
        for path in scripts():
            text = re.sub(r'/\*.*?\*/', '', path.read_text(encoding='utf-8'), flags=re.S)       # i18n.js shows t('key') in its comments
            for m in re.finditer(r"(?<![\w.$])t\('([\w.-]+)'", text):
                if m.group(1) not in EN:
                    missing.append(f'{path.name}: {m.group(1)}')
            for m in re.finditer(r"(?<![\w.$])tn\('([\w.-]+)'", text):
                if f'{m.group(1)}.other' not in EN:
                    missing.append(f'{path.name}: {m.group(1)}.other')
        self.assertEqual(missing, [])

    def test_the_layer_calls_no_server_and_builds_no_markup(self):
        code = (STATIC / 'i18n.js').read_text(encoding='utf-8')
        self.assertNotRegex(code, r'\bfetch\s*\(|XMLHttpRequest|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(')
        self.assertIn('document.documentElement.lang = sfLang', code)


if __name__ == '__main__':
    unittest.main()
