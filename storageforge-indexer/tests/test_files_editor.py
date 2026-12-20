"""SF Files' editor engine, first slice (static/editor/*.js), run in Node where it is installed: the piece table against a plain string
through random edits (line counts, lines, offsets, CR LF across pieces, snapshots), the decoder and detectors, and the tokenizer
re-tokenising from a line's start state as it would after an edit. Skips without node."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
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


EDITING = r'''
const { Editor, lineDiff } = await import(process.argv[1] + '/editor.js');
const { InputModel } = await import(process.argv[1] + '/input.js');
const out = {};
let now = 0; const clock = () => now;
const ed = new Editor('alpha\nbeta\ngamma\n', { clock });
// typing groups into one undo step while it is quick; a pause starts a new one
ed.setCursors([{ anchor: 5, head: 5 }]);
for (const ch of '12') { ed.insertText(ch); now += 100; }
now += 5000; ed.insertText('3');
out.typed = ed.text;
ed.undo(); out.undo1 = ed.text; ed.undo(); out.undo2 = ed.text; ed.redo(); out.redo = ed.text;
// several cursors: one edit each, one undo step for all
const m = new Editor('a\nb\nc', { clock });
m.setCursors([{ anchor: 1, head: 1 }, { anchor: 3, head: 3 }, { anchor: 5, head: 5 }]);
m.insertText('!');
out.multi = m.text; out.multiCursors = m.cursors.map(c => c.head);
m.undo(); out.multiUndo = m.text;
// a paste of three lines into three cursors puts one line at each
m.setCursors([{ anchor: 0, head: 0 }, { anchor: 2, head: 2 }, { anchor: 4, head: 4 }]);
m.insertText('x\ny\nz'); out.paste = m.text;
// Ctrl+D: the word, then its next occurrences; Ctrl+Shift+L: all of them
const w = new Editor('foo bar foo baz foo', { clock });
w.addNextOccurrence(); w.addNextOccurrence(); w.addNextOccurrence(); out.ctrlD = w.cursors.map(c => [c.anchor, c.head]);
w.insertText('qux'); out.ctrlDText = w.text;
const w2 = new Editor('foo bar foo baz foo', { clock }); w2.selectAllOccurrences(); out.ctrlShiftL = w2.cursors.length;
// overlapping cursors merge
const o = new Editor('abcdef', { clock }); o.setCursors([{ anchor: 1, head: 4 }, { anchor: 3, head: 5 }]); out.merged = o.cursors;
// backspace across CRLF and a surrogate pair removes the whole of each
const c = new Editor('a\r\nb😀', { clock }); c.setCursors([{ anchor: 6, head: 6 }]); c.deleteBackward(); out.surrogate = c.text;
c.setCursors([{ anchor: 3, head: 3 }]); c.deleteBackward(); out.crlf = c.text;
// newline keeps the indentation and the file's line ending
const n = new Editor('if x:\r\n    y', { eol: 'CRLF', clock }); n.setCursors([{ anchor: 12, head: 12 }]); n.newline(); out.newline = n.text;
// find and replace, regular expressions with groups, whole words, case
const f = new Editor('Cat cat CAT concat', { clock });
out.findCase = f.findAll('cat', { caseSensitive: true }).length;
out.findWord = f.findAll('cat', { wholeWord: true }).length;
out.replaced = f.replaceAll('(c)(at)', '$2$1', { regex: true }); out.replacedText = f.text;
f.undo(); out.replaceUndo = f.text;
let bad = null; try { f.pattern('(', { regex: true }); } catch (e) { bad = 'error'; } out.badRegex = bad;
// moving with shift extends; without, collapses
const mv = new Editor('hello world', { clock }); mv.move('wordRight', true); out.sel = mv.selections(); mv.move('right'); out.collapsed = mv.cursors;
// encoding back as the file came
const enc = new Editor('é\n', { clock });
out.utf8bom = Array.from(enc.encode('utf-8', true)); out.latin1 = Array.from(enc.encode('latin-1')); out.utf16 = Array.from(enc.encode('utf-16le', true));
let nolatin = null; try { new Editor('€').encode('latin-1'); } catch (e) { nolatin = 'refused'; } out.noLatin = nolatin;
// the diff a save shows
out.diff = lineDiff('a\nb\nc\nd', 'a\nB\nc\nd\ne', 1).map(o => o.kind + o.text);
// the input model: typing, IME composition, keys, paste
const ed2 = new Editor('', { clock }); const commands = [];
const im = new InputModel(ed2, { onCommand: (c, a) => commands.push([c, a]) });
const ev = o => ({ preventDefault() { this.prevented = true; }, ...o });
im.handle('beforeinput', ev({ inputType: 'insertText', data: 'a' }));
im.handle('compositionstart', ev({}));
im.handle('beforeinput', ev({ inputType: 'insertText', data: 'に', isComposing: true }));
im.handle('compositionupdate', ev({ data: 'にほ' }));
out.during = ed2.text;
im.handle('compositionend', ev({ data: '日本' }));
out.after = ed2.text;
const k = ev({ key: 'Backspace' }); im.handle('keydown', k); out.backspace = ed2.text; out.prevented = k.prevented === true;
im.handle('keydown', ev({ key: 'z', ctrlKey: true })); out.ctrlZ = ed2.text;
im.handle('paste', ev({ clipboardData: { getData: () => 'pasted' } })); out.pasted = ed2.text;
im.handle('keydown', ev({ key: 's', ctrlKey: true })); out.saveCommand = commands.some(([c]) => c === 'save');
const copied = {}; ed2.selectAll(); im.handle('cut', ev({ clipboardData: { setData: (t, v) => { copied[t] = v; } } }));
out.cut = [copied['text/plain'], ed2.text];
console.log(JSON.stringify(out));
'''


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class EditingInNode(unittest.TestCase):
    def test_editing_undo_cursors_find_replace_encoding_and_input(self):
        r = subprocess.run(['node', '--input-type=module', '-e', EDITING, str(EDITOR)], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual((got['typed'], got['undo1'], got['undo2'], got['redo']),
                         ('alpha123\nbeta\ngamma\n', 'alpha12\nbeta\ngamma\n', 'alpha\nbeta\ngamma\n', 'alpha12\nbeta\ngamma\n'))
        self.assertEqual((got['multi'], got['multiCursors'], got['multiUndo']), ('a!\nb!\nc!', [2, 5, 8], 'a\nb\nc'))
        self.assertEqual(got['paste'], 'xa\nyb\nzc')
        self.assertEqual(got['ctrlD'], [[0, 3], [8, 11], [16, 19]])
        self.assertEqual((got['ctrlDText'], got['ctrlShiftL']), ('qux bar qux baz qux', 3))
        self.assertEqual(got['merged'], [{'anchor': 1, 'head': 5}])
        self.assertEqual((got['surrogate'], got['crlf']), ('a\r\nb', 'ab'))
        self.assertEqual(got['newline'], 'if x:\r\n    y\r\n    ')
        self.assertEqual((got['findCase'], got['findWord'], got['replaced']), (2, 3, 4))     # 'cat' and the 'cat' in 'concat'
        self.assertEqual((got['replacedText'], got['replaceUndo'], got['badRegex']), ('atC atc ATC conatc', 'Cat cat CAT concat', 'error'))
        self.assertEqual((got['sel'], got['collapsed']), (['hello'], [{'anchor': 5, 'head': 5}]))
        self.assertEqual((got['utf8bom'], got['latin1'], got['utf16'], got['noLatin']),
                         ([0xef, 0xbb, 0xbf, 0xc3, 0xa9, 10], [0xe9, 10], [0xff, 0xfe, 0xe9, 0, 10, 0], 'refused'))
        self.assertEqual(got['diff'], [' a', '-b', '+B', ' c', ' d', '+e'])
        self.assertEqual((got['during'], got['after']), ('a', 'a日本'))           # nothing of a composition until it ends
        self.assertEqual((got['backspace'], got['prevented'], got['ctrlZ']), ('a日', True, 'a日本'))
        self.assertEqual((got['pasted'], got['saveCommand'], got['cut']), ('a日本pasted', True, ['a日本pasted', '']))



ROUNDTRIP = r'''
const { decode } = await import(process.argv[1] + '/buffer.js');
const { Editor, editable } = await import(process.argv[1] + '/editor.js');
const hex = u => Buffer.from(u).toString('hex');
const cases = {
  utf8BomBadByte: [0xef, 0xbb, 0xbf, 0x61, 0xff, 0x62], utf16OddLength: [0xff, 0xfe, 0x61, 0x00, 0x62],
  utf16LoneSurrogate: [0xff, 0xfe, 0x00, 0xd8, 0x61, 0x00], doubleUtf8Bom: [0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf, 0x61],
  latin1C1: [0x61, 0x80, 0x9f, 0xe9], utf8: [0x63, 0x61, 0x66, 0xc3, 0xa9], utf16le: [0xff, 0xfe, 0x61, 0x00, 0x3d, 0xd8, 0x00, 0xde],
};
const out = {};
for (const [name, bytes] of Object.entries(cases)) {
  const d = decode(new Uint8Array(bytes));
  const ok = editable(new Uint8Array(bytes));
  let same = null;
  if (d.text !== null) { try { same = hex(new Editor(d.text).encode(d.encoding, d.bom)) === hex(bytes); } catch (e) { same = false; } }
  out[name] = { encoding: d.encoding, editable: ok, same };
}
console.log(JSON.stringify(out));
'''


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class EncodingRoundTrip(unittest.TestCase):
    """The security review of phase 2, M3: a file opens for editing only when saving it untouched gives back its own bytes."""

    def test_a_file_is_editable_only_when_it_comes_back_byte_for_byte(self):
        r = subprocess.run(['node', '--input-type=module', '-e', ROUNDTRIP, str(EDITOR)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        for name in ('utf8BomBadByte', 'utf16OddLength', 'utf16LoneSurrogate'):
            self.assertFalse(got[name]['editable'], name)
        for name in ('doubleUtf8Bom', 'latin1C1', 'utf8', 'utf16le'):
            self.assertTrue(got[name]['editable'], name)
            self.assertTrue(got[name]['same'], name)
        self.assertEqual(got['latin1C1']['encoding'], 'latin-1')


REPLACE = r'''
const { Editor } = await import(process.argv[1] + '/editor.js');
const out = {};
for (const [text, re, rep] of [['aab xaab', 'a+(?=b)|a', 'X'], ['ab-ab', '(?<=-)a', '[$&]'], ['k=v; x=y', '(?<k>\\w)=(?<v>\\w)', '$<v>=$<k> $$'],
                               ['abc', 'b', "$`|$'"]]) {
  const ed = new Editor(text);
  ed.replaceAll(re, rep, { regex: true, caseSensitive: true });
  out[re] = [ed.text, text.replace(new RegExp(re, 'gu'), rep)];
}
console.log(JSON.stringify(out));
'''


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class ReplaceAsJavaScriptDoes(unittest.TestCase):
    """The security review of phase 2, L2: replace-all gives what String.prototype.replace gives, lookarounds and all."""

    def test_replace_all_matches_javascripts_own(self):
        r = subprocess.run(['node', '--input-type=module', '-e', REPLACE, str(EDITOR)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        for pattern, (ours, js) in json.loads(r.stdout.strip().splitlines()[-1]).items():
            self.assertEqual(ours, js, pattern)


FINDER = r'''
const { search, WorkerFinder, LIMIT } = await import(process.argv[1] + '/find.js');
const { Editor } = await import(process.argv[1] + '/editor.js');
const out = {};
const r = search('x'.repeat(20), 'x', {}, 5);
out.capped = [r.matches.length, r.capped];
// what crosses from a Worker is cloned: replace from a clone as from the original
const ed = new Editor('k=v');
const cloned = structuredClone(search('k=v', '(?<k>\\w)=(?<v>\\w)', { regex: true, caseSensitive: true }).matches);
ed.replaceMatches(cloned, '$<v>=$1', { regex: true });
out.fromClone = ed.text;
// a Worker that never answers is ended at the deadline, and the search says so
let ended = false;
const silent = () => ({ postMessage() {}, terminate() { ended = true; }, onmessage: null });
const t0 = Date.now();
try { await new WorkerFinder(silent, 200).find('aaaa', '(a+)+$', { regex: true }); out.timeout = 'answered'; }
catch (e) { out.timeout = e.message.includes('took longer') && ended && Date.now() - t0 < 2000 ? 'stopped' : e.message; }
out.limit = LIMIT;
console.log(JSON.stringify(out));
'''


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class FindInAWorker(unittest.TestCase):
    """The security review of phase 2, L3: a person's pattern runs in a Worker with a deadline and a cap on matches."""

    def test_capped_cloned_and_stopped_at_the_deadline(self):
        r = subprocess.run(['node', '--input-type=module', '-e', FINDER, str(EDITOR)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(got['capped'], [5, True])
        self.assertEqual((got['fromClone'], got['timeout'], got['limit']), ('v=k', 'stopped', 10000))


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class WorkspaceInNode(unittest.TestCase):
    def test_identity_history_and_close_guards_survive_layout_changes(self):
        script = r'''
import assert from 'node:assert/strict';
const { Workspace } = await import(process.argv[1] + '/workspace.js');
const w = new Workspace();
const first = w.open('nas', 'L2E', 'a', '/a');
first.dirty = true; first.loaded = 'first';
const other = w.open('backup', 'L2E', 'a', '/a');
const collision = w.open('nas', 'L_8', 'a', '/a'); // same display name, different bytes
assert.equal(w.open('nas', 'L2E', 'a', '/a'), first);
assert.equal(w.tabs.length, 3);
w.arrange('columns');
assert.deepEqual(w.panes.map(p => p.selected), [other, first]);
w.arrange('rows');
assert.equal(w.active.selected.loaded, 'first');
assert.equal(w.close(first, () => false), false);
assert.equal(first.abort.signal.aborted, false);
assert.equal(w.dirty, true);
w.arrange('single');
assert.equal(w.active.selected, first);
w.select(collision);
assert.equal(w.close(collision), true);
assert.equal(w.active.selected, first);
w.arrange('columns');
first.saving = true;
assert.equal(w.close(first, () => true), false);
first.saving = false;
assert.equal(w.close(first, () => true), true);
assert.equal(w.layout, 'single');
assert.equal(w.active.selected, other);
assert.equal(w.dirty, false);
assert.equal(first.abort.signal.aborted, true);
const reopened = w.open('nas', 'L2E', 'a', '/a');
w.select(first); // a late callback for the old document cannot select its replacement
assert.equal(w.active.selected, reopened);
assert.notEqual(first, reopened);
assert.equal(reopened.loaded, undefined);
'''
        r = subprocess.run(['node', '--input-type=module', '-e', script, str(EDITOR)], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
