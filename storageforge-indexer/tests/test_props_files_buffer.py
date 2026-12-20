"""SF Files' editor buffer (static/editor/buffer.js, the piece table) by properties: any sequence of inserts and deletes, run in Node, gives
the text, line count, lines and line starts a plain string does, CR LF and surrogate pairs at piece boundaries included, and a snapshot
restores exactly. One Node process for the whole run, asked one example at a time. Skips without node or hypothesis."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from props import HAVE, given, settings, st, scaled

EDITOR = Path(__file__).resolve().parent.parent / 'storageforge_files' / 'static' / 'editor'
DRIVER = r'''
import { createInterface } from 'node:readline';
const { PieceTable } = await import(process.argv[1] + '/buffer.js');
const rl = createInterface({ input: process.stdin });
for await (const line of rl) {
  const { start, ops } = JSON.parse(line);
  const pt = new PieceTable(start);
  let snap = null, snapText = null, error = null;
  try {
    for (const [op, at, x] of ops) {
      if (op === 'i') pt.insert(Math.min(at, pt.length), x);
      else if (op === 'd') { const a = Math.min(at, pt.length); pt.delete(a, Math.min(x, pt.length - a)); }
      else if (op === 's') { snap = pt.snapshot(); snapText = pt.getText(); }
    }
  } catch (e) { error = String(e); }
  const lines = []; const starts = [];
  for (let i = 0; i < pt.lineCount; i++) { lines.push(pt.getLine(i)); starts.push(pt.lineStart(i)); }
  const lineOf = starts.map(s => pt.lineOf(s));
  let restored = null;
  if (snap) { pt.restore(snap); restored = pt.getText() === snapText; }
  process.stdout.write(JSON.stringify({ error, text: pt.getText ? (snap ? snapText : pt.getText()) : '', lines, starts, lineOf, restored, count: lines.length }) + '\n');
}
'''

PIECES = st.sampled_from(['a', 'bc', '\n', '\r', '\r\n', 'x\ny', '😀', 'é', '\t', ' ', ' '])
OPS = st.lists(st.one_of(st.tuples(st.just('i'), st.integers(0, 60), st.lists(PIECES, min_size=1, max_size=4).map(''.join)),
                         st.tuples(st.just('d'), st.integers(0, 60), st.integers(1, 5)),
                         st.tuples(st.just('s'), st.just(0), st.just(0))), max_size=30)


def lines_of(text: str) -> list[str]:
    return re.split(r'\r\n|\r|\n', text)


@unittest.skipUnless(HAVE and shutil.which('node'), 'needs hypothesis and node')
class PieceTableProps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = subprocess.Popen(['node', '--input-type=module', '-e', DRIVER, str(EDITOR)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    text=True, encoding='utf-8', bufsize=1)

    @classmethod
    def tearDownClass(cls):
        cls.node.stdin.close()
        cls.node.wait(10)

    def ask(self, start, ops):
        self.node.stdin.write(json.dumps({'start': start, 'ops': ops}) + '\n')
        self.node.stdin.flush()
        return json.loads(self.node.stdout.readline())

    @settings(max_examples=scaled(150, 3000), deadline=None)
    @given(start=st.lists(PIECES, max_size=8).map(''.join), ops=OPS)
    def test_any_edits_give_what_a_plain_string_gives(self, start, ops):
        # JavaScript counts UTF-16 code units: the offsets the edits use are in those, and so is the model
        got = self.ask(start, ops)
        self.assertIsNone(got['error'])
        want, snap = model_utf16(start, ops)
        if snap is not None:
            self.assertTrue(got['restored'])
        text = from_utf16(want)
        self.assertEqual(got['lines'], lines_of(text))
        self.assertEqual(got['count'], len(lines_of(text)))
        self.assertEqual(got['lineOf'], list(range(got['count'])))
        starts = [0]
        for m in re.finditer(r'\r\n|\r|\n', text):
            starts.append(len(text[:m.end()].encode('utf-16-le', 'surrogatepass')) // 2)
        self.assertEqual(got['starts'], starts)


def model_utf16(start: str, ops):
    """The same edits on UTF-16 code units, as JavaScript makes them (an insert or a delete may split a surrogate pair)."""
    units = list(start.encode('utf-16-le'))
    text = [bytes(units[i:i + 2]) for i in range(0, len(units), 2)]
    snap = None
    for op, at, x in ops:
        if op == 'i':
            at = min(at, len(text))
            ins = x.encode('utf-16-le')
            text = text[:at] + [ins[i:i + 2] for i in range(0, len(ins), 2)] + text[at:]
        elif op == 'd':
            at = min(at, len(text))
            text = text[:at] + text[at + min(x, len(text) - at):]
        else:
            snap = list(text)
    return text, snap


def from_utf16(units) -> str:
    return b''.join(units).decode('utf-16-le', 'surrogatepass')


if __name__ == '__main__':
    unittest.main()
