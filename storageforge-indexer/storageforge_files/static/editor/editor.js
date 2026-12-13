// The editor engine's core (docs/superpowers/specs/2026-12-12-sf-files-design.md, "The editor engine"), phase 2's first real slice:
// editing on the piece table, cursors and selections (any number of them), grouped undo and redo, find and replace with regular
// expressions, and the text a save writes back, in the encoding, line endings and BOM the file came with. No DOM here: the view
// (view.js) and the input model (input.js) drive it, and the tests run it in Node.
import { PieceTable, decode } from './buffer.js';

const WORD = /[\p{L}\p{N}_]/u;
const GROUP_MS = 800;              // typing within this of the last keystroke joins the same undo step

// A cursor is {anchor, head}: offsets in the text; a selection when they differ. The head is where the caret is.
const lo = c => Math.min(c.anchor, c.head), hi = c => Math.max(c.anchor, c.head);

function merge(cursors) {
  // sorted by position, overlapping or touching selections joined, so an edit never touches the same text twice
  const s = cursors.map(c => ({ ...c })).sort((a, b) => lo(a) - lo(b));
  const out = [];
  for (const c of s) {
    const last = out[out.length - 1];
    if (last && (lo(c) < hi(last) || (lo(c) === hi(last) && lo(c) === hi(c) && lo(last) === hi(last)))) {
      const a = Math.min(lo(last), lo(c)), b = Math.max(hi(last), hi(c));
      out[out.length - 1] = last.head >= last.anchor ? { anchor: a, head: b } : { anchor: b, head: a };
    } else out.push(c);
  }
  return out;
}

export class Editor {
  constructor(text, { eol = 'LF', clock = () => Date.now() } = {}) {
    this.buffer = new PieceTable(text);
    this.original = text;
    this.eol = eol === 'CRLF' ? '\r\n' : eol === 'CR' ? '\r' : '\n';
    this.cursors = [{ anchor: 0, head: 0 }];
    this.undoStack = []; this.redoStack = [];
    this.clock = clock; this.lastKind = null; this.lastAt = 0;
    this.listeners = new Set();
  }

  get text() { return this.buffer.getText(); }
  get length() { return this.buffer.length; }
  get dirty() { return this.text !== this.original; }
  onChange(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  _changed(kind) { for (const fn of this.listeners) fn(kind); }

  // ── positions ──────────────────────────────────────────────────────
  position(offset) { const line = this.buffer.lineOf(offset); return { line, column: offset - this.buffer.lineStart(line) }; }
  offsetAt(line, column) {
    line = Math.max(0, Math.min(this.buffer.lineCount - 1, line));
    return this.buffer.lineStart(line) + Math.max(0, Math.min(column, this.buffer.getLine(line).length));
  }
  setCursors(list) { this.cursors = merge(list.map(c => ({ anchor: clamp(c.anchor, this.length), head: clamp(c.head, this.length) }))); this.lastKind = null; this._changed('cursors'); }
  selections() { return this.cursors.map(c => this.buffer.getText(lo(c), hi(c))); }

  // ── one edit at every cursor, as one undo step ─────────────────────
  _step(kind) {
    const now = this.clock();
    const join = kind === 'type' && this.lastKind === 'type' && now - this.lastAt < GROUP_MS;
    if (!join) this.undoStack.push({ pieces: this.buffer.snapshot(), cursors: this.cursors.map(c => ({ ...c })) });
    if (this.undoStack.length > 1000) this.undoStack.shift();
    this.redoStack = [];
    this.lastKind = kind; this.lastAt = now;
  }

  edit(fn, kind = 'edit') {
    // fn(cursor) -> {from, to, text, caret?}: the range each cursor replaces (back to front, so earlier offsets stay true)
    const plan = merge(this.cursors).map(c => ({ c, ...fn(c) })).filter(e => e && (e.to > e.from || e.text));
    if (!plan.length) return false;
    this._step(kind);
    plan.sort((a, b) => b.from - a.from);
    let shift = 0;
    const after = [];
    for (const e of plan) {
      if (e.to > e.from) this.buffer.delete(e.from, e.to - e.from);
      if (e.text) this.buffer.insert(e.from, e.text);
      after.push({ at: e.from + (e.caret ?? e.text.length), delta: e.text.length - (e.to - e.from), from: e.from });
    }
    // carets in document order, each moved by the edits before it
    after.sort((a, b) => a.from - b.from);
    this.cursors = merge(after.map(a => { const p = a.at + shift; shift += a.delta; return { anchor: p, head: p }; }));
    this._changed(kind);
    return true;
  }

  insertText(text) {
    const lines = text.split(/\r\n|\r|\n/);
    const per = lines.length === this.cursors.length && this.cursors.length > 1 ? lines : null;   // one line a cursor, as VS Code pastes
    let i = 0;                                   // edit() visits the cursors in document order
    return this.edit(c => ({ from: lo(c), to: hi(c), text: per ? per[i++] : lines.join(this.eol) }),
      text.length === 1 && text !== '\n' ? 'type' : 'edit');
  }

  newline() {
    return this.edit(c => {
      const { line } = this.position(lo(c));
      const indent = /^[\t ]*/.exec(this.buffer.getLine(line))[0];
      return { from: lo(c), to: hi(c), text: this.eol + indent };
    });
  }

  deleteBackward() {
    return this.edit(c => {
      if (hi(c) > lo(c)) return { from: lo(c), to: hi(c), text: '' };
      if (c.head === 0) return null;
      const back = this.buffer.getText(c.head - 2, c.head) === '\r\n' ? 2 : surrogate(this.buffer.getText(c.head - 2, c.head)) ? 2 : 1;
      return { from: c.head - back, to: c.head, text: '' };
    }, 'delete');
  }

  deleteForward() {
    return this.edit(c => {
      if (hi(c) > lo(c)) return { from: lo(c), to: hi(c), text: '' };
      if (c.head >= this.length) return null;
      const fwd = this.buffer.getText(c.head, c.head + 2) === '\r\n' ? 2 : surrogate(this.buffer.getText(c.head, c.head + 2)) ? 2 : 1;
      return { from: c.head, to: c.head + fwd, text: '' };
    }, 'delete');
  }

  // ── moving ─────────────────────────────────────────────────────────
  move(how, extend = false) {
    this.cursors = merge(this.cursors.map(c => {
      let to;
      if (!extend && c.anchor !== c.head && (how === 'left' || how === 'right')) to = how === 'left' ? lo(c) : hi(c);
      else to = this._target(c.head, how);
      return extend ? { anchor: c.anchor, head: to } : { anchor: to, head: to };
    }));
    this.lastKind = null;
    this._changed('cursors');
  }

  _target(at, how) {
    const { line, column } = this.position(at);
    switch (how) {
      case 'left': return at === 0 ? 0 : at - (this.buffer.getText(at - 2, at) === '\r\n' || surrogate(this.buffer.getText(at - 2, at)) ? 2 : 1);
      case 'right': return at >= this.length ? at : at + (this.buffer.getText(at, at + 2) === '\r\n' || surrogate(this.buffer.getText(at, at + 2)) ? 2 : 1);
      case 'up': return line === 0 ? 0 : this.offsetAt(line - 1, column);
      case 'down': return line >= this.buffer.lineCount - 1 ? this.length : this.offsetAt(line + 1, column);
      case 'home': { const ind = /^[\t ]*/.exec(this.buffer.getLine(line))[0].length; return this.offsetAt(line, column === ind ? 0 : ind); }
      case 'end': return this.offsetAt(line, Infinity);
      case 'wordLeft': { let p = at; const t = this.buffer.getText(Math.max(0, at - 200), at); let i = t.length;
        while (i > 0 && !WORD.test(t[i - 1])) i--; while (i > 0 && WORD.test(t[i - 1])) i--; return p - (t.length - i); }
      case 'wordRight': { const t = this.buffer.getText(at, at + 200); let i = 0;
        while (i < t.length && !WORD.test(t[i])) i++; while (i < t.length && WORD.test(t[i])) i++; return at + i; }
      case 'docStart': return 0;
      case 'docEnd': return this.length;
      default: return at;
    }
  }

  selectAll() { this.cursors = [{ anchor: 0, head: this.length }]; this._changed('cursors'); }

  addCursor(offset) { this.setCursors([...this.cursors, { anchor: offset, head: offset }]); }

  addCursorVertical(dir) {
    // Ctrl+Alt+Up/Down: a new caret on the line above or below each caret, at the same column
    const extra = this.cursors.map(c => { const { line, column } = this.position(c.head);
      const l = line + dir; return l < 0 || l >= this.buffer.lineCount ? null : this.offsetAt(l, column); }).filter(x => x !== null);
    this.setCursors([...this.cursors, ...extra.map(o => ({ anchor: o, head: o }))]);
  }

  _word(at) {
    const t = this.buffer.getText(Math.max(0, at - 200), at + 200), base = Math.max(0, at - 200);
    let a = at - base, b = at - base;
    while (a > 0 && WORD.test(t[a - 1])) a--;
    while (b < t.length && WORD.test(t[b])) b++;
    return { anchor: base + a, head: base + b };
  }

  addNextOccurrence() {
    // Ctrl+D: the word under a lone caret first, then the next occurrence of the last selection, wrapping
    const last = this.cursors[this.cursors.length - 1];
    if (last.anchor === last.head) { const w = this._word(last.head); if (w.anchor !== w.head) { this.cursors[this.cursors.length - 1] = w; this._changed('cursors'); } return; }
    const needle = this.buffer.getText(lo(last), hi(last)), text = this.text;
    let i = text.indexOf(needle, hi(last));
    if (i < 0) i = text.indexOf(needle);
    if (i < 0 || this.cursors.some(c => lo(c) === i)) return;
    this.setCursors([...this.cursors, { anchor: i, head: i + needle.length }]);
  }

  selectAllOccurrences() {
    // Ctrl+Shift+L
    const c = this.cursors[0];
    const w = c.anchor === c.head ? this._word(c.head) : c;
    const needle = this.buffer.getText(lo(w), hi(w));
    if (!needle) return;
    this.setCursors(this.findAll(needle, { regex: false, caseSensitive: true }).map(m => ({ anchor: m.from, head: m.to })));
  }

  // ── undo and redo ──────────────────────────────────────────────────
  undo() { return this._swap(this.undoStack, this.redoStack); }
  redo() { return this._swap(this.redoStack, this.undoStack); }
  _swap(from, to) {
    const s = from.pop();
    if (!s) return false;
    to.push({ pieces: this.buffer.snapshot(), cursors: this.cursors.map(c => ({ ...c })) });
    this.buffer.restore(s.pieces);
    this.cursors = s.cursors;
    this.lastKind = null;
    this._changed('undo');
    return true;
  }

  // ── find and replace ──────────────────────────────────────────────
  pattern(query, { regex = false, caseSensitive = false, wholeWord = false } = {}) {
    let src = regex ? query : query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (wholeWord) src = `(?<![\\p{L}\\p{N}_])(?:${src})(?![\\p{L}\\p{N}_])`;
    return new RegExp(src, 'gu' + (caseSensitive ? '' : 'i'));
  }

  findAll(query, opts = {}, limit = 10000) {
    if (!query) return [];
    const re = this.pattern(query, opts), text = this.text, out = [];
    let m;
    while ((m = re.exec(text)) && out.length < limit) {
      if (m[0] === '') { re.lastIndex++; continue; }
      out.push({ from: m.index, to: m.index + m[0].length, match: m });
    }
    return out;
  }

  findNext(query, opts = {}) {
    const all = this.findAll(query, opts);
    if (!all.length) return null;
    const from = hi(this.cursors[this.cursors.length - 1]);
    const m = all.find(x => x.from >= from) || all[0];
    this.setCursors([{ anchor: m.from, head: m.to }]);
    return m;
  }

  replaceAll(query, replacement, opts = {}) {
    // one undo step; $1 and $<name> in the replacement when a regular expression is used, as JavaScript's replace takes them
    const all = this.findAll(query, opts, Infinity);
    if (!all.length) return 0;
    const text = this.text;
    this.cursors = all.map(m => ({ anchor: m.from, head: m.to }));
    // each replacement expanded from its own match, in the whole text, as String.prototype.replace expands it: never by running the
    // pattern again on the matched text alone, where a lookaround sees other neighbours
    const texts = new Map(all.map(m => [m.from, opts.regex ? expand(replacement, m.match, text) : replacement]));
    this.edit(c => ({ from: lo(c), to: hi(c), text: texts.get(lo(c)) ?? '' }), 'replace');
    return all.length;
  }

  // ── what a save writes ─────────────────────────────────────────────
  encode(encoding = 'utf-8', bom = false) {
    const text = this.text;
    if (encoding === 'utf-16le' || encoding === 'utf-16be') {
      const out = new Uint8Array(text.length * 2 + (bom ? 2 : 0)); let o = 0;
      if (bom) { out[o++] = encoding === 'utf-16le' ? 0xff : 0xfe; out[o++] = encoding === 'utf-16le' ? 0xfe : 0xff; }
      for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i);
        if (encoding === 'utf-16le') { out[o++] = c & 255; out[o++] = c >> 8; } else { out[o++] = c >> 8; out[o++] = c & 255; } }
      return out;
    }
    if (encoding === 'latin-1') {
      const out = new Uint8Array(text.length);
      for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); if (c > 255) throw new RangeError(`character ${i} has no Latin-1 byte`); out[i] = c; }
      return out;
    }
    const body = new TextEncoder().encode(text);
    if (!bom) return body;
    const out = new Uint8Array(body.length + 3); out.set([0xef, 0xbb, 0xbf]); out.set(body, 3); return out;
  }

  markSaved() { this.original = this.text; this._changed('saved'); }
}

function expand(template, m, whole) {
  // GetSubstitution of the ECMAScript standard: $$, $&, $`, $', $1..$99, $<name>
  return template.replace(/\$(\$|&|`|'|\d{1,2}|<([^>]*)>)/g, (all, what, name) => {
    if (what === '$') return '$';
    if (what === '&') return m[0];
    if (what === '`') return whole.slice(0, m.index);
    if (what === "'") return whole.slice(m.index + m[0].length);
    if (name !== undefined) return m.groups ? (m.groups[name] ?? '') : all;
    let n = parseInt(what, 10);
    if (what.length === 2 && n >= m.length) { n = parseInt(what[0], 10); return n >= 1 && n < m.length ? (m[n] ?? '') + what[1] : all; }
    return n >= 1 && n < m.length ? (m[n] ?? '') : all;
  });
}

function clamp(n, max) { return Math.max(0, Math.min(max, n | 0)); }
function surrogate(two) { return two.length === 2 && /[\uD800-\uDBFF][\uDC00-\uDFFF]/.test(two); }

// Whether a file may be edited: only when saving it untouched gives back its own bytes (the security review of phase 2, M3), so an
// edit never changes a byte nobody touched.
export function editable(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const d = decode(u8);
  if (d.text === null) return false;
  let back;
  try { back = new Editor(d.text).encode(d.encoding, d.bom); } catch (e) { return false; }
  if (back.length !== u8.length) return false;
  for (let i = 0; i < u8.length; i++) if (back[i] !== u8[i]) return false;
  return true;
}

// ── the diff a save shows first ───────────────────────────────────────
export function lineDiff(before, after, context = 3) {
  // Myers' O(ND) diff on lines; [{kind: ' ' | '-' | '+', text, a, b}] with only `context` unchanged lines around each change
  const A = before.split(/\r\n|\r|\n/), B = after.split(/\r\n|\r|\n/);
  const n = A.length, m = B.length, max = n + m, v = new Map([[1, 0]]), trace = [];
  outer: for (let d = 0; d <= max; d++) {
    trace.push(new Map(v));
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && (v.get(k - 1) ?? -1) < (v.get(k + 1) ?? -1)) ? (v.get(k + 1) ?? 0) : (v.get(k - 1) ?? 0) + 1;
      let y = x - k;
      while (x < n && y < m && A[x] === B[y]) { x++; y++; }
      v.set(k, x);
      if (x >= n && y >= m) break outer;
    }
    if (d > 20000) break;
  }
  const ops = [];
  let x = n, y = m;
  for (let d = trace.length - 1; d >= 0 && (x > 0 || y > 0); d--) {
    const vv = trace[d], k = x - y;
    const prevK = k === -d || (k !== d && (vv.get(k - 1) ?? -1) < (vv.get(k + 1) ?? -1)) ? k + 1 : k - 1;
    const px = vv.get(prevK) ?? 0, py = px - prevK;
    while (x > px && y > py) { ops.push({ kind: ' ', text: A[x - 1], a: x, b: y }); x--; y--; }
    if (d > 0) { if (x === px) { ops.push({ kind: '+', text: B[y - 1], a: x, b: y }); y--; } else { ops.push({ kind: '-', text: A[x - 1], a: x, b: y }); x--; } }
  }
  while (x > 0 && y > 0) { ops.push({ kind: ' ', text: A[x - 1], a: x, b: y }); x--; y--; }
  ops.reverse();
  const keep = new Set();
  ops.forEach((o, i) => { if (o.kind !== ' ') for (let j = Math.max(0, i - context); j <= Math.min(ops.length - 1, i + context); j++) keep.add(j); });
  return ops.filter((_, i) => keep.has(i));
}
