"""SF Files' editor engine, first slice (static/editor/*.js), run in Node where it is installed: the piece table against a plain string
through random edits (line counts, lines, offsets, CR LF across pieces, snapshots), the decoder and detectors, and the tokenizer
re-tokenising from a line's start state as it would after an edit. Skips without node."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

EDITOR = Path(__file__).resolve().parent.parent / 'storageforge_files' / 'static' / 'editor'

SCRIPT = r'''
const { PieceTable, decode, detectEol, detectIndent } = await import(process.argv[1] + '/buffer.js');
const { Highlighter, languageOf } = await import(process.argv[1] + '/highlight.js');
const out = {};
let seed = 12345; const rnd = n => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
const pieces = ['a', 'bc', '\n', '\r\n', '\r', 'x\ny', '😀', 'é', '\t  ', ''];
const lines = s => s.split(/\r\n|\r|\n/);
let bad = 0;
for (let round = 0; round < 200; round++) {
  let plain = 'start\r\nline two\n'; const pt = new PieceTable(plain); const snaps = [];
  for (let k = 0; k < 30; k++) {
    snaps.push([pt.snapshot(), plain]);
    if (rnd(3) && plain.length) { const at = rnd(plain.length); const len = rnd(Math.min(5, plain.length - at)) + 1; pt.delete(at, len); plain = plain.slice(0, at) + plain.slice(at + len); }
    else { const at = rnd(plain.length + 1); const t = pieces[rnd(pieces.length)]; pt.insert(at, t); plain = plain.slice(0, at) + t + plain.slice(at); }
    const want = lines(plain);
    if (pt.getText() !== plain || pt.lineCount !== want.length || want.some((l, i) => pt.getLine(i) !== l)) { bad++; break; }
    for (let i = 0; i < want.length; i++) { if (pt.lineOf(pt.lineStart(i)) !== i) { bad++; break; } }
  }
  const [snap, then] = snaps[rnd(snaps.length)];
  pt.restore(snap);
  if (pt.getText() !== then) bad++;
}
out.bad = bad;
const enc = s => new TextEncoder().encode(s);
out.utf8 = decode(enc('café')).encoding;
out.bom = decode(new Uint8Array([0xef, 0xbb, 0xbf, 0x61])).bom;
out.latin = decode(new Uint8Array([0x63, 0x61, 0x66, 0xe9])).text;
out.eol = [detectEol('a\nb\n'), detectEol('a\r\nb\r\n'), detectEol('a\r\nb\n')];
out.indent = [detectIndent('a\n  b\n  c\n'), detectIndent('a\n\tb\n\tc\n')];
out.langs = [languageOf('docker-compose.yml'), languageOf('x', '#!/bin/bash'), languageOf('a.py'), languageOf('nginx.conf'), languageOf('Dockerfile'), languageOf('main.tf')];
const src = ['def f():', '    """doc', '    still doc', '    """', '    return 1  # one'];
const hl = new Highlighter('python');
const all = []; let st = 'root';
for (const l of src) { const r = hl.tokenize(l, st); all.push(r); st = r.state; }
out.docState = all[1].state;
out.ret = all[4].tokens.map(t => [src[4].slice(t[0], t[1]), t[2]]);
const again = new Highlighter('python');
out.same = JSON.stringify(again.tokenize(src[3], again.stateBefore(3, i => src[i])).tokens) === JSON.stringify(all[3].tokens);
console.log(JSON.stringify(out));
'''


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class EngineInNode(unittest.TestCase):
    def test_buffer_detectors_and_tokenizer(self):
        r = subprocess.run(['node', '--input-type=module', '-e', SCRIPT, str(EDITOR)], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(got['bad'], 0)
        self.assertEqual((got['utf8'], got['bom'], got['latin']), ('utf-8', True, 'café'))
        self.assertEqual(got['eol'], ['LF', 'CRLF', 'mixed'])
        self.assertEqual(got['indent'], [{'kind': 'spaces', 'size': 2}, {'kind': 'tabs', 'size': 4}])
        self.assertEqual(got['langs'], ['compose', 'shell', 'python', 'nginx', 'dockerfile', 'hcl'])
        self.assertEqual(got['docState'], 'tq')
        self.assertEqual(got['ret'], [['return', 'kw'], ['1', 'num'], ['# one', 'com']])
        self.assertTrue(got['same'])


if __name__ == '__main__':
    unittest.main()
