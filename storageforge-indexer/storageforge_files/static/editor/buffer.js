// The editor engine's buffer (docs/superpowers/specs/2026-12-12-sf-files-design.md, "The editor engine"): a piece table. The original
// text is kept as loaded and never changed; edits go to an append-only add buffer; the document is a list of pieces pointing into one
// or the other, each knowing its own line breaks. Phase 1 opens files read-only, so insert and delete are here for the editor phase and
// for the property tests; offset/line lookups walk the pieces (the balanced tree of the design replaces the list in phase 2, behind
// the same methods). No dependency.

export function decode(bytes) {
  // the text, the encoding it was read as, and whether it had a byte order mark: so a save can write it back the same way. Every
  // decoder is fatal and keeps a second BOM as text: bytes a decoder would replace or drop would be lost on save. A file with a BOM
  // that does not decode as its BOM says is not text here (text: null: the page shows it as hex). Without a BOM: UTF-8, else ISO-8859-1,
  // one character for each byte, so every byte comes back as it was.
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const strict = (label, part) => { try { return new TextDecoder(label, { fatal: true, ignoreBOM: true }).decode(part); } catch (e) { return null; } };
  if (u8[0] === 0xef && u8[1] === 0xbb && u8[2] === 0xbf) return { text: strict('utf-8', u8.subarray(3)), encoding: 'utf-8', bom: true };
  if (u8[0] === 0xff && u8[1] === 0xfe) return { text: strict('utf-16le', u8.subarray(2)), encoding: 'utf-16le', bom: true };
  if (u8[0] === 0xfe && u8[1] === 0xff) return { text: strict('utf-16be', u8.subarray(2)), encoding: 'utf-16be', bom: true };
  const utf8 = strict('utf-8', u8);
  if (utf8 !== null) return { text: utf8, encoding: 'utf-8', bom: false };
  let latin = '';
  for (let i = 0; i < u8.length; i += 0x8000) latin += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return { text: latin, encoding: 'latin-1', bom: false };
}

export function detectEol(text) {
  let lf = 0, crlf = 0, cr = 0;
  const n = Math.min(text.length, 1 << 20);
  for (let i = 0; i < n; i++) {
    const c = text.charCodeAt(i);
    if (c === 13) { if (text.charCodeAt(i + 1) === 10) { crlf++; i++; } else cr++; } else if (c === 10) lf++;
  }
  const kinds = [lf && 'LF', crlf && 'CRLF', cr && 'CR'].filter(Boolean);
  return kinds.length > 1 ? 'mixed' : kinds[0] || 'LF';
}

export function detectIndent(text) {
  const lines = text.slice(0, 1 << 18).split(/\r\n|\r|\n/, 2000);
  let tabs = 0; const widths = {};
  for (const l of lines) {
    if (l.startsWith('\t')) tabs++;
    else { const m = /^( +)\S/.exec(l); if (m) widths[m[1].length] = (widths[m[1].length] || 0) + 1; }
  }
  const spaces = Object.values(widths).reduce((a, b) => a + b, 0);
  if (tabs > spaces) return { kind: 'tabs', size: 4 };
  for (const w of [2, 4, 8, 3]) if (widths[w]) return { kind: 'spaces', size: w };
  return { kind: 'spaces', size: 4 };
}

function breaks(text) {
  // offsets just past each line break: \n, \r\n (one break) and a lone \r
  const out = [];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10) out.push(i + 1);
    else if (c === 13) { if (text.charCodeAt(i + 1) === 10) i++; out.push(i + 1); }
  }
  return out;
}

export class PieceTable {
  constructor(original) {
    this.buffers = [original, ''];
    this.pieces = original.length ? [{ buf: 0, start: 0, length: original.length, lines: breaks(original) }] : [];
    this._lineIndex = null;
  }

  get length() { return this.pieces.reduce((a, p) => a + p.length, 0); }

  _text(p) { return this.buffers[p.buf].substr(p.start, p.length); }

  getText(from = 0, to = this.length) {
    let out = '', pos = 0;
    for (const p of this.pieces) {
      const end = pos + p.length;
      if (end > from && pos < to) out += this._text(p).slice(Math.max(0, from - pos), Math.min(p.length, to - pos));
      pos = end;
      if (pos >= to) break;
    }
    return out;
  }

  _index() {
    // the offset at which each line starts, from the pieces' own break lists
    if (this._lineIndex) return this._lineIndex;
    const starts = [0]; let pos = 0;
    for (const p of this.pieces) { for (const b of p.lines) starts.push(pos + b); pos += p.length; }
    // a \r at the end of one piece and \n at the start of the next are one break: drop the second start
    const out = [];
    for (const s of starts) {
      if (out.length && s === out[out.length - 1] + 1 && this.getText(s - 2, s) === '\r\n' && this._breakAt(s - 1)) { out[out.length - 1] = s; continue; }
      out.push(s);
    }
    this._lineIndex = out;
    return out;
  }

  _breakAt(off) { const t = this.getText(off - 1, off); return t === '\r'; }

  get lineCount() { return this._index().length; }

  lineStart(i) { return this._index()[i]; }

  getLine(i) {
    const idx = this._index();
    if (i < 0 || i >= idx.length) return '';
    const end = i + 1 < idx.length ? idx[i + 1] : this.length;
    return this.getText(idx[i], end).replace(/\r\n$|\r$|\n$/, '');
  }

  lineOf(offset) {
    const idx = this._index();
    let lo = 0, hi = idx.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (idx[mid] <= offset) lo = mid; else hi = mid - 1; }
    return lo;
  }

  _split(offset) {
    // the index of the piece that starts at offset, splitting one if needed
    let pos = 0;
    for (let i = 0; i < this.pieces.length; i++) {
      const p = this.pieces[i];
      if (offset === pos) return i;
      if (offset < pos + p.length) {
        const k = offset - pos;
        const a = { buf: p.buf, start: p.start, length: k }, b = { buf: p.buf, start: p.start + k, length: p.length - k };
        a.lines = breaks(this._text(a)); b.lines = breaks(this._text(b));
        this.pieces.splice(i, 1, a, b);
        return i + 1;
      }
      pos += p.length;
    }
    return this.pieces.length;
  }

  insert(offset, text) {
    if (!text) return;
    if (offset < 0 || offset > this.length) throw new RangeError('offset outside the document');
    const start = this.buffers[1].length;
    this.buffers[1] += text;
    const i = this._split(offset);
    this.pieces.splice(i, 0, { buf: 1, start, length: text.length, lines: breaks(text) });
    this._lineIndex = null;
  }

  delete(offset, length) {
    if (length <= 0) return;
    if (offset < 0 || offset + length > this.length) throw new RangeError('range outside the document');
    const a = this._split(offset), b = this._split(offset + length);
    this.pieces.splice(a, b - a);
    this._lineIndex = null;
  }

  snapshot() { return this.pieces.map(p => ({ ...p })); }

  restore(snap) { this.pieces = snap.map(p => ({ ...p })); this._lineIndex = null; }
}
