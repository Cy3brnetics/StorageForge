// The editor engine's editable view: the read-only view's virtualised lines and highlighting (view.js's way), with the carets, the
// selections and an IME composition drawn over them, a click to place the caret (Alt+click adds one, a drag selects), and the hidden
// textarea of the input model (input.js) kept at the caret, where an IME shows its candidates. Content is only ever set as text.
import { InputModel } from './input.js';

const LINE = 20, MARGIN = 20, GUTTER = 64;

export class EditView {
  constructor(host, editor, highlighter, { announce = () => {}, label = 'File', onCommand = () => {} } = {}) {
    this.editor = editor; this.hl = highlighter; this.announce = announce; this.composition = null;
    this.el = document.createElement('div');
    this.el.className = 'ed editing';
    this.lines = document.createElement('div');
    this.lines.className = 'ed-lines';
    this.el.append(this.lines);
    this.ta = document.createElement('textarea');
    this.ta.className = 'ed-input';
    this.ta.setAttribute('aria-label', `${label}, editing. Ctrl+S saves, Ctrl+Z undoes, Ctrl+F finds, Ctrl+H replaces, Ctrl+D adds the next match`);
    this.ta.setAttribute('aria-multiline', 'true');
    this.ta.spellcheck = false; this.ta.autocapitalize = 'off'; this.ta.setAttribute('autocorrect', 'off'); this.ta.wrap = 'off';
    this.el.append(this.ta);
    host.replaceChildren(this.el);
    this.charWidth = this.measure();
    this.input = new InputModel(editor, { announce, onCommand: (cmd, arg) => {
      if (cmd === 'composition') { this.composition = arg; this.render(); } else onCommand(cmd, arg);
    } });
    this.input.attach(this.ta);
    editor.onChange(kind => { if (kind !== 'cursors') this.hl.invalidateFrom(0); this.render(); this.reveal(); });
    this.el.addEventListener('scroll', () => this.render(), { passive: true });
    this.el.addEventListener('mousedown', e => this.mouse(e));
    this.el.addEventListener('focus', () => this.ta.focus());
    this.render();
  }

  measure() {
    const probe = document.createElement('span');
    probe.className = 'ed-line'; probe.style.position = 'absolute'; probe.style.visibility = 'hidden'; probe.style.paddingLeft = '0';
    probe.textContent = 'M'.repeat(100);
    this.lines.append(probe);
    const w = probe.getBoundingClientRect().width / 100 || 7.8;
    probe.remove();
    return w;
  }

  focus() { this.ta.focus(); }

  offsetFromPoint(x, y) {
    const r = this.el.getBoundingClientRect();
    const line = Math.floor((y - r.top + this.el.scrollTop) / LINE);
    const col = Math.round((x - r.left + this.el.scrollLeft - GUTTER) / this.charWidth);
    return this.editor.offsetAt(line, expandTabsBack(this.editor.buffer.getLine(Math.max(0, line)), Math.max(0, col)));
  }

  mouse(e) {
    if (e.button !== 0) return;
    e.preventDefault();
    const at = this.offsetFromPoint(e.clientX, e.clientY);
    if (e.altKey) this.editor.addCursor(at);
    else if (e.shiftKey) { const c = this.editor.cursors[this.editor.cursors.length - 1]; this.editor.setCursors([{ anchor: c.anchor, head: at }]); }
    else this.editor.setCursors([{ anchor: at, head: at }]);
    const anchor = this.editor.cursors[this.editor.cursors.length - 1].anchor;
    const move = ev => { const h = this.offsetFromPoint(ev.clientX, ev.clientY); const rest = this.editor.cursors.slice(0, -1);
      this.editor.setCursors([...rest, { anchor, head: h }]); };
    const up = () => { window.removeEventListener('mousemove', move); window.removeEventListener('mouseup', up); };
    if (!e.altKey) { window.addEventListener('mousemove', move); window.addEventListener('mouseup', up); }
    this.ta.focus();
  }

  reveal() {
    const c = this.editor.cursors[this.editor.cursors.length - 1];
    const { line, column } = this.editor.position(c.head);
    const top = line * LINE, h = this.el.clientHeight || 600;
    if (top < this.el.scrollTop) this.el.scrollTop = top;
    else if (top + LINE > this.el.scrollTop + h) this.el.scrollTop = top + LINE - h;
    const x = GUTTER + visualColumn(this.editor.buffer.getLine(line), column) * this.charWidth;
    this.ta.style.top = `${top}px`; this.ta.style.left = `${x}px`;
  }

  render() {
    const ed = this.editor, buf = ed.buffer;
    this.lines.style.height = `${buf.lineCount * LINE}px`;
    const top = this.el.scrollTop, height = this.el.clientHeight || 600;
    const first = Math.max(0, Math.floor(top / LINE) - MARGIN), last = Math.min(buf.lineCount - 1, Math.ceil((top + height) / LINE) + MARGIN);
    // what each line shows of the carets and selections
    const marks = new Map();
    for (const c of ed.cursors) {
      const a = Math.min(c.anchor, c.head), b = Math.max(c.anchor, c.head);
      const la = buf.lineOf(a), lb = buf.lineOf(b), lh = buf.lineOf(c.head);
      for (let l = Math.max(la, first); l <= Math.min(lb, last); l++) {
        const start = l === la ? a - buf.lineStart(l) : 0, end = l === lb ? b - buf.lineStart(l) : buf.getLine(l).length + 1;
        if (end > start) (marks.get(l) || marks.set(l, { sel: [], carets: [] }).get(l)).sel.push([start, end]);
      }
      if (lh >= first && lh <= last) (marks.get(lh) || marks.set(lh, { sel: [], carets: [] }).get(lh)).carets.push(c.head - buf.lineStart(lh));
    }
    const frag = document.createDocumentFragment();
    let state = this.hl.stateBefore(first, i => buf.getLine(i));
    for (let i = first; i <= last; i++) {
      const text = buf.getLine(i);
      const { tokens, state: next } = this.hl.tokenize(text, state);
      this.hl.ends[i] = next; state = next;
      const row = document.createElement('div');
      row.className = 'ed-line'; row.style.top = `${i * LINE}px`;
      const g = document.createElement('span'); g.className = 'ed-gutter'; g.textContent = String(i + 1); g.setAttribute('aria-hidden', 'true');
      row.append(g);
      const m = marks.get(i);
      for (const [s, e] of m ? m.sel : []) row.append(box('ed-sel', visualColumn(text, s), visualColumn(text, Math.min(e, text.length)) + (e > text.length ? 1 : 0), this.charWidth));
      paintTokens(row, text, tokens);
      for (const col of m ? m.carets : []) {
        const caret = box('ed-caret', visualColumn(text, col), visualColumn(text, col), this.charWidth);
        row.append(caret);
        if (this.composition && i === buf.lineOf(ed.cursors[ed.cursors.length - 1].head)) {
          const comp = document.createElement('span'); comp.className = 'ed-composition'; comp.textContent = this.composition;
          comp.style.left = `${GUTTER + visualColumn(text, col) * this.charWidth}px`;
          row.append(comp);
        }
      }
      frag.append(row);
    }
    this.lines.replaceChildren(frag);
  }
}

function box(cls, from, to, w) {
  const b = document.createElement('span');
  b.className = cls; b.setAttribute('aria-hidden', 'true');
  b.style.left = `${GUTTER + from * w}px`; b.style.width = `${Math.max(cls === 'ed-caret' ? 2 : 0, (to - from) * w)}px`;
  return b;
}

function paintTokens(row, text, tokens) {
  let pos = 0;
  for (const [a, b, cls] of tokens) {
    if (a > pos) row.append(text.slice(pos, a));
    const s = document.createElement('span'); s.className = `t-${cls}`; s.textContent = text.slice(a, b); row.append(s);
    pos = b;
  }
  if (pos < text.length) row.append(text.slice(pos));
}

export function visualColumn(line, column, tab = 4) {
  let v = 0;
  for (let i = 0; i < column && i < line.length; i++) v = line[i] === '\t' ? (Math.floor(v / tab) + 1) * tab : v + 1;
  return v + Math.max(0, column - line.length);
}

function expandTabsBack(line, visual, tab = 4) {
  let v = 0;
  for (let i = 0; i < line.length; i++) {
    const next = line[i] === '\t' ? (Math.floor(v / tab) + 1) * tab : v + 1;
    if (visual < (v + next) / 2) return i;
    v = next;
  }
  return line.length;
}
