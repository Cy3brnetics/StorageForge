// The hex view (the fallback for anything that is not text): 16 bytes a row, virtualised like the text view, its bytes fetched in
// pages of 64 KiB as they come into view. Read-only in phase 1; the hex editor comes with the other editors.

const ROW = 20, PAGE = 1 << 16, PER = 16;

export class HexView {
  constructor(host, size, fetchPage, { announce = () => {}, label = 'File' } = {}) {
    this.size = size; this.fetchPage = fetchPage; this.pages = new Map(); this.announce = announce;
    this.rows = Math.max(1, Math.ceil(size / PER));
    this.el = document.createElement('div');
    this.el.className = 'ed hex';
    this.el.tabIndex = 0;
    this.el.setAttribute('role', 'textbox');
    this.el.setAttribute('aria-readonly', 'true');
    this.el.setAttribute('aria-multiline', 'true');
    this.el.setAttribute('aria-label', `${label}, ${size} bytes, shown as hexadecimal, read only`);
    this.inner = document.createElement('div');
    this.inner.className = 'ed-lines';
    this.inner.style.height = `${this.rows * ROW}px`;
    this.el.append(this.inner);
    host.replaceChildren(this.el);
    this.el.addEventListener('scroll', () => this.render(), { passive: true });
    this.el.addEventListener('keydown', e => {
      if (e.key === 'PageDown') { e.preventDefault(); this.el.scrollTop += this.el.clientHeight - ROW; }
      if (e.key === 'PageUp') { e.preventDefault(); this.el.scrollTop -= this.el.clientHeight - ROW; }
      if (e.key === 'ArrowDown') { e.preventDefault(); this.el.scrollTop += ROW; }
      if (e.key === 'ArrowUp') { e.preventDefault(); this.el.scrollTop -= ROW; }
    });
    this.render();
  }

  async page(n) {
    if (!this.pages.has(n)) this.pages.set(n, this.fetchPage(n * PAGE, PAGE).then(b => new Uint8Array(b)));
    return this.pages.get(n);
  }

  async render() {
    const top = this.el.scrollTop, height = this.el.clientHeight || 600;
    const first = Math.max(0, Math.floor(top / ROW) - 10), last = Math.min(this.rows - 1, Math.ceil((top + height) / ROW) + 10);
    const frag = document.createDocumentFragment();
    for (let r = first; r <= last; r++) {
      const off = r * PER, page = Math.floor(off / PAGE);
      let bytes;
      try { bytes = await this.page(page); } catch (e) { this.announce(`Could not read the file: ${e.message}`); return; }
      const slice = bytes.subarray(off - page * PAGE, Math.min(off - page * PAGE + PER, bytes.length));
      const row = document.createElement('div');
      row.className = 'ed-line';
      row.style.top = `${r * ROW}px`;
      const g = document.createElement('span');
      g.className = 'ed-gutter';
      g.textContent = off.toString(16).padStart(8, '0');
      const hex = Array.from(slice, b => b.toString(16).padStart(2, '0')).join(' ').padEnd(PER * 3 - 1, ' ');
      const ascii = Array.from(slice, b => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
      row.append(g, `${hex}  ${ascii}`);
      frag.append(row);
    }
    this.inner.replaceChildren(frag);
  }
}
