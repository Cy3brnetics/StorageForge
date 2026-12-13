// The editor engine's view, read-only in phase 1: only the lines in view (and a margin) are in the DOM, reused as the view scrolls;
// a gutter of line numbers; highlighting from the incremental tokenizer; a long line cut with a marker; find (Ctrl+F, F3) and go to
// line (Ctrl+G). It is a focusable read-only textbox for screen readers, and every action says what it did in the page's live region.
// Content is only ever set as text, never as HTML.

const LINE = 20, MARGIN = 20, LONG = 10000;

export class TextView {
  constructor(host, buffer, highlighter, { announce = () => {}, label = 'File' } = {}) {
    this.buffer = buffer; this.hl = highlighter; this.announce = announce; this.matchLine = -1;
    this.el = document.createElement('div');
    this.el.className = 'ed';
    this.el.tabIndex = 0;
    this.el.setAttribute('role', 'textbox');
    this.el.setAttribute('aria-readonly', 'true');
    this.el.setAttribute('aria-multiline', 'true');
    this.el.setAttribute('aria-label', `${label}, read only, ${buffer.lineCount} lines. Ctrl+F finds, Ctrl+G goes to a line`);
    this.lines = document.createElement('div');
    this.lines.className = 'ed-lines';
    this.lines.style.height = `${buffer.lineCount * LINE}px`;
    this.el.append(this.lines);
    host.replaceChildren(this.el);
    this.pool = new Map();
    this.el.addEventListener('scroll', () => this.render(), { passive: true });
    this.el.addEventListener('keydown', e => this.key(e));
    this.render();
  }

  render() {
    const top = this.el.scrollTop, height = this.el.clientHeight || 600;
    const first = Math.max(0, Math.floor(top / LINE) - MARGIN);
    const last = Math.min(this.buffer.lineCount - 1, Math.ceil((top + height) / LINE) + MARGIN);
    const keep = new Set();
    let state = this.hl.stateBefore(first, i => this.buffer.getLine(i));
    for (let i = first; i <= last; i++) {
      keep.add(i);
      const text = this.buffer.getLine(i);
      const { tokens, state: next } = this.hl.tokenize(text, state);
      this.hl.ends[i] = next;
      state = next;
      let row = this.pool.get(i);
      if (!row) {
        row = document.createElement('div');
        row.className = 'ed-line';
        row.style.top = `${i * LINE}px`;
        this.lines.append(row);
        this.pool.set(i, row);
        this.paint(row, i, text, tokens);
      }
      row.classList.toggle('match', i === this.matchLine);
    }
    for (const [i, row] of this.pool) if (!keep.has(i)) { row.remove(); this.pool.delete(i); }
  }

  paint(row, i, text, tokens) {
    const gutter = document.createElement('span');
    gutter.className = 'ed-gutter';
    gutter.textContent = String(i + 1);
    gutter.setAttribute('aria-hidden', 'true');
    row.append(gutter);
    const shown = text.length > LONG ? text.slice(0, LONG) : text;
    let pos = 0;
    for (const [a, b, cls] of tokens) {
      if (a >= shown.length) break;
      if (a > pos) row.append(shown.slice(pos, a));
      const s = document.createElement('span');
      s.className = `t-${cls}`;
      s.textContent = shown.slice(a, Math.min(b, shown.length));
      row.append(s);
      pos = Math.min(b, shown.length);
    }
    if (pos < shown.length) row.append(shown.slice(pos));
    if (text.length > LONG) {
      const cut = document.createElement('span');
      cut.className = 'ed-cut';
      cut.textContent = ` … ${text.length - LONG} more characters on this line`;
      row.append(cut);
    }
  }

  goTo(line) {
    const n = Math.max(1, Math.min(this.buffer.lineCount, line | 0));
    this.matchLine = n - 1;
    this.el.scrollTop = (n - 1) * LINE - this.el.clientHeight / 3;
    this.pool.forEach(r => r.remove()); this.pool.clear();
    this.render();
    this.announce(`Line ${n}: ${this.buffer.getLine(n - 1).slice(0, 200)}`);
  }

  find(term, from = this.matchLine + 1) {
    if (!term) return;
    const lower = term.toLowerCase();
    for (let k = 0; k < this.buffer.lineCount; k++) {
      const i = (from + k) % this.buffer.lineCount;
      if (this.buffer.getLine(i).toLowerCase().includes(lower)) { this.goTo(i + 1); return; }
    }
    this.announce(`${term} is not in this file`);
  }

  ask(label, then) {
    const box = document.createElement('form');
    box.className = 'ed-find';
    const lab = document.createElement('label');
    lab.textContent = label;
    const input = document.createElement('input');
    input.type = 'text';
    lab.append(' ', input);
    const close = document.createElement('button');
    close.type = 'button'; close.textContent = 'Close';
    box.append(lab, close);
    const done = () => { box.remove(); this.el.focus(); };
    box.addEventListener('submit', e => { e.preventDefault(); then(input.value); });
    box.addEventListener('keydown', e => { if (e.key === 'Escape') { e.preventDefault(); done(); } });
    close.addEventListener('click', done);
    this.el.parentElement.append(box);
    input.focus();
  }

  key(e) {
    const ctrl = e.ctrlKey || e.metaKey;
    if (ctrl && e.key.toLowerCase() === 'f') { e.preventDefault(); this.ask('Find', t => { this.lastFind = t; this.find(t); }); }
    else if (ctrl && e.key.toLowerCase() === 'g') { e.preventDefault(); this.ask('Go to line', t => this.goTo(parseInt(t, 10))); }
    else if (e.key === 'F3' && this.lastFind) { e.preventDefault(); this.find(this.lastFind); }
    else if (e.key === 'PageDown') { e.preventDefault(); this.el.scrollTop += this.el.clientHeight - LINE; }
    else if (e.key === 'PageUp') { e.preventDefault(); this.el.scrollTop -= this.el.clientHeight - LINE; }
    else if (e.key === 'ArrowDown') { e.preventDefault(); this.el.scrollTop += LINE; }
    else if (e.key === 'ArrowUp') { e.preventDefault(); this.el.scrollTop -= LINE; }
    else if (ctrl && e.key === 'Home') { e.preventDefault(); this.goTo(1); }
    else if (ctrl && e.key === 'End') { e.preventDefault(); this.goTo(this.buffer.lineCount); }
  }
}
