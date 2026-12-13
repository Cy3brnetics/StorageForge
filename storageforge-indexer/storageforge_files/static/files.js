// SF Files' page: one library of every managed host. A folder renders at once from StorageForge's index, then that one folder is
// checked on its host and the view is corrected in place (new, gone, changed), with when the index last saw it. Search is
// StorageForge's. Each document stays bound to its host and byte path. No library, nothing from another site; content is only ever set as
// text. Routes: #/h/<host>/<p> for a folder.
import { PieceTable, decode, detectEol, detectIndent } from './editor/buffer.js';
import { Highlighter, languageOf } from './editor/highlight.js';
import { TextView } from './editor/view.js';
import { HexView } from './editor/hex.js';
import { Editor, editable, lineDiff } from './editor/editor.js';
import { EditView } from './editor/editview.js';
import { WorkerFinder } from './editor/find.js';
import { Workspace } from './editor/workspace.js';

const $ = id => document.getElementById(id);
const B64_ROOT = 'Lw';
const VERIFY_AFTER = 300, PREFETCH_AFTER = 150;
// each page counts its folders on its own: two tabs of one person never cancel each other's checks
const TAB = Array.from(crypto.getRandomValues(new Uint8Array(9)), b => b.toString(16).padStart(2, '0')).join('');
const state = { role: null, host: null, p: B64_ROOT, gen: 0, folder: null, view: localStorage.getItem('sff.view') || 'list', prefetched: new Map(), abort: null };

function say(text) { const l = $('live'); l.textContent = ''; setTimeout(() => { l.textContent = text; }, 30); }

async function api(path, params = {}, opts = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) for (const x of [].concat(v)) if (x !== undefined && x !== null && x !== '') q.append(k, x);
  const r = await fetch(`${path}${q.toString() ? '?' + q : ''}`, { credentials: 'same-origin', signal: opts.signal });
  if (r.status === 401) { location.href = '/authelia/'; throw new Error('sign in'); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(data.error || `${r.status}`); e.status = r.status; e.data = data; throw e; }
  return data;
}

function size(n) {
  if (n === null || n === undefined) return '';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB']; let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${i ? v.toFixed(1) : v} ${u[i]}`;
}
function when(t) { return t ? new Date(t * 1000).toLocaleString() : ''; }
function ago(t) {
  if (!t) return 'never';
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 90) return 'just now';
  if (s < 5400) return `${Math.round(s / 60)} minutes ago`;
  if (s < 129600) return `${Math.round(s / 3600)} hours ago`;
  return `${Math.round(s / 86400)} days ago`;
}
function b64join(p, n) {
  // a child's path, as URL-safe base64, from its folder's and its own name's: joined as bytes, so no name is ever reinterpreted
  const dec = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
  const a = dec(p), b = dec(n);
  const out = new Uint8Array((a.length === 1 ? 1 : a.length + 1) + b.length);
  out.set(a); let o = a.length;
  if (a.length !== 1) out[o++] = 47;
  out.set(b, o);
  return btoa(String.fromCharCode(...out)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const STATE_WORD = { new: '+ new since the scan', gone: '✕ gone since the scan', changed: '! changed since the scan', unchecked: '? not checked', live: 'live', same: '', index: '' };

// ── the sidebar ──────────────────────────────────────────────────────
// Nested disclosure lists, not a recursive loader. Only a deliberate expansion
// reads an index listing. Opening a folder also fills in its breadcrumb trail.
const roots = new Map();
function branch(host, p, name, parent, detail = '') {
  const li = document.createElement('li');
  const row = document.createElement('div'); row.className = 'branch';
  const toggle = document.createElement('button');
  toggle.type = 'button'; toggle.className = 'toggle';
  toggle.setAttribute('aria-label', `Subfolders of ${name}`);
  const link = document.createElement('button'); link.type = 'button'; link.textContent = name;
  link.addEventListener('click', () => go(host, p));
  if (detail) { const small = document.createElement('small'); small.textContent = detail; link.append(small); }
  const list = document.createElement('ul');
  const note = document.createElement('li'); note.className = 'note'; note.setAttribute('role', 'status');
  list.append(note); row.append(toggle, link); li.append(row, list); parent.append(li);
  const node = { li, link, list, note, children: new Map(), revision: 0, expand };
  function expand(open) {
    list.hidden = !open;
    toggle.setAttribute('aria-expanded', String(open));
    toggle.textContent = open ? '▾' : '▸';
  }
  expand(false);
  toggle.addEventListener('click', async () => {
    expand(list.hidden);
    if (list.hidden || node.loaded) return;
    const revision = ++node.revision;
    note.textContent = 'Reading index…';
    try {
      const folder = await api('/api/folder', { host, p });
      if (node.revision === revision) populate(node, folder);
    } catch (e) { if (node.revision === revision) note.textContent = e.message; }
  });
  return node;
}

function populate(node, folder) {
  node.revision++;
  const keep = new Set();
  for (const e of folder.entries) {
    if (e.type !== 'dir' || e.state === 'gone') continue;
    const p = b64join(folder.p, e.n);
    keep.add(p);
    if (!node.children.has(p)) node.children.set(p, branch(folder.host, p, e.name, node.list));
  }
  for (const [p, child] of node.children) {
    if (!keep.has(p)) { child.li.remove(); node.children.delete(p); }
  }
  node.loaded = true;
  node.note.textContent = keep.size ? '' : 'No subfolders shown';
}

function revealFolder(folder) {
  let node = roots.get(folder.host);
  if (!node) return;
  for (const c of folder.crumbs.slice(1)) {
    node.expand(true);
    if (!node.children.has(c.p)) node.children.set(c.p, branch(folder.host, c.p, c.name, node.list));
    node = node.children.get(c.p);
  }
  node.link.setAttribute('aria-current', 'page');
  node.expand(true);
  populate(node, folder);
  state.branch = node;
}

async function loadHosts() {
  const data = await api('/api/hosts');
  const ul = $('hosts'); ul.replaceChildren();
  const note = $('index-state');
  note.hidden = data.index === 'ok';
  note.textContent = data.index === 'ok' ? '' : 'The index is not answering: folders can still be checked live, and search is unavailable.';
  for (const h of data.hosts) {
    roots.set(h.name, branch(h.name, B64_ROOT, h.name, ul, h.indexed ? `scanned ${ago(h.scanned_at)}` : 'not in the index'));
  }
  if (!data.hosts.length) { const li = document.createElement('li'); li.className = 'note'; li.textContent = 'No host is open to you: an admin adds a rule.'; ul.append(li); }
  return data.hosts;
}

// ── a folder ─────────────────────────────────────────────────────────
function go(host, p) {
  const hash = `#/h/${encodeURIComponent(host)}/${p}`;
  if (location.hash === hash) openFolder(host, p);
  else location.hash = hash;
}

function beginNavigation() {
  state.abort?.abort();
  state.abort = new AbortController();
  $('recheck').disabled = true;
  return ++state.gen;
}

async function openFolder(host, p) {
  const gen = beginNavigation();
  state.host = host; state.p = p; state.folder = null;
  state.branch?.link.removeAttribute('aria-current');
  state.branch = null;
  $('results').hidden = true; $('folder').hidden = false;
  $('crumbs').replaceChildren(); $('entries').tBodies[0].replaceChildren(); $('grid').replaceChildren();
  $('empty').hidden = true;
  renderStatus(`Reading the index for ${host}…`);
  const key = `${host}/${p}`;
  let folder = state.prefetched.get(key);
  state.prefetched.delete(key);
  try {
    if (!folder) folder = await api('/api/folder', { host, p }, { signal: state.abort.signal });
  } catch (e) {
    if (gen !== state.gen || e.name === 'AbortError') return;
    renderStatus(`✕ ${e.message}`); $('entries').tBodies[0].replaceChildren(); return;
  }
  if (gen !== state.gen) return;
  state.folder = folder;
  revealFolder(folder);
  $('recheck').disabled = false;
  renderCrumbs(host, folder.crumbs);
  renderEntries(folder.entries, folder.p);
  const idx = folder.index;
  renderStatus(idx.state === 'ok' ? `From the index, scanned ${ago(idx.scanned_at)}. Checking on ${host}…`
    : idx.state === 'not-indexed' ? `Not in the index. Checking on ${host}…` : `The index is not answering. Checking on ${host}…`);
  document.title = `${folder.path} on ${host}`;
  setTimeout(() => { if (gen === state.gen) verify(gen, false); }, VERIFY_AFTER);
}

async function verify(gen, fresh) {
  $('recheck').disabled = true;
  let res;
  try {
    res = await api('/api/verify', { host: state.host, p: state.p, gen, tab: TAB, fresh: fresh ? 1 : '' }, { signal: state.abort.signal });
  } catch (e) {
    if (e.name === 'AbortError' || (e.data && e.data.cancelled)) return;
    if (gen === state.gen) renderStatus(`✕ Could not check: ${e.message}`);
    return;
  } finally { if (gen === state.gen) $('recheck').disabled = false; }
  if (gen !== state.gen) return;
  if (state.branch) populate(state.branch, res);
  renderEntries(res.entries, res.p);
  const c = res.counts || {};
  const scanned = res.index.scanned_at ? `index scanned ${ago(res.index.scanned_at)}` : 'not in the index';
  const diffs = ['new', 'gone', 'changed'].filter(k => c[k]).map(k => `${c[k]} ${k}`).join(', ');
  const text = {
    verified: `✓ Checked on ${state.host} ${res.cached ? '(a moment ago)' : 'now'}: ${diffs || 'as the index has it'}; ${scanned}.`,
    truncated: `! Checked on ${state.host}, but the folder holds more than ${res.cap} entries: those past it are not checked. ${diffs}`,
    unreachable: `✕ Could not check on ${state.host}: ${res.why}. Shown as the index has it (${scanned}).`,
    denied: `✕ Not checked: ${res.why}. Shown as the index has it (${scanned}).`,
    'index-unavailable': `! The index is not answering: shown live from ${state.host}.`,
  }[res.state] || `${res.state}: ${res.why || ''}`;
  const wb = res.write_back;
  const wbText = !wb ? '' : wb.state === 'sent' ? ` The index was corrected (${['added', 'updated', 'removed'].filter(k => wb[k]).map(k => `${wb[k]} ${k}`).join(', ') || 'nothing to change'}${wb.needs_scan ? `; ${wb.needs_scan} wait for a scan` : ''}).`
    : wb.state === 'off' ? '' : ` ! The index was not corrected: ${wb.why}.`;
  renderStatus(text + wbText + (res.hidden ? ` ${res.hidden} hidden by your access rules.` : ''));
  say(text);
}

function renderStatus(t) { $('status').textContent = t; }

function renderCrumbs(host, crumbs) {
  const ol = $('crumbs'); ol.replaceChildren();
  const hli = document.createElement('li');
  const hb = document.createElement('button'); hb.type = 'button'; hb.textContent = `${host}:`; hb.addEventListener('click', () => go(host, B64_ROOT));
  hli.append(hb); ol.append(hli);
  crumbs.forEach((c, i) => {
    if (i === 0) return;
    const li = document.createElement('li');
    const b = document.createElement('button'); b.type = 'button'; b.textContent = c.name;
    if (i === crumbs.length - 1) b.setAttribute('aria-current', 'page');
    b.addEventListener('click', () => go(host, c.p));
    li.append(b); ol.append(li);
  });
}

function entryAction(e, parentP) {
  const p = b64join(parentP, e.n);
  if (e.state === 'gone') return null;
  const { host, folder } = state;
  if (e.type === 'dir') return () => go(host, p);
  const path = `${folder.path === '/' ? '' : folder.path}/${e.name}`;
  return () => openFile(host, p, e.name, path);
}

function prefetch(e, parentP, gen) {
  if (gen !== state.gen) return;
  if (e.type !== 'dir') return;
  const p = b64join(parentP, e.n), key = `${state.host}/${p}`;
  if (state.prefetched.has(key)) return;
  api('/api/folder', { host: state.host, p }).then(f => {
    if (gen !== state.gen) return;
    state.prefetched.set(key, f);
    if (state.prefetched.size > 50) state.prefetched.delete(state.prefetched.keys().next().value);
  }).catch(() => {});
}

function renderEntries(entries, parentP) {
  const focused = $('folder').contains(document.activeElement) ? document.activeElement.dataset.name : null;
  const tb = $('entries').tBodies[0]; tb.replaceChildren();
  const grid = $('grid'); grid.replaceChildren();
  $('entries').hidden = state.view !== 'list'; grid.hidden = state.view !== 'grid';
  $('empty').hidden = entries.length > 0;
  $('empty').textContent = 'This folder is empty, or nothing in it is open to you.';
  for (const e of entries) {
    const tr = document.createElement('tr');
    if (e.state === 'gone') tr.className = 'gone';
    const td = document.createElement('td');
    const act = entryAction(e, parentP);
    const label = `${e.type === 'dir' ? '📁 ' : e.type === 'symlink' ? '↪ ' : ''}${e.name}${e.type === 'dir' ? '/' : ''}`;
    const el = act ? document.createElement('button') : document.createElement('span');
    if (act) { el.type = 'button'; el.className = 'open'; el.addEventListener('click', act); }
    el.textContent = label; el.dataset.name = e.n;
    if (act && e.type === 'dir') {
      const gen = state.gen;
      let t = null;
      el.addEventListener('pointerenter', () => { t = setTimeout(() => prefetch(e, parentP, gen), PREFETCH_AFTER); });
      el.addEventListener('pointerleave', () => clearTimeout(t));
      el.addEventListener('focus', () => prefetch(e, parentP, gen));
    }
    td.append(el);
    if (e.target) { const s = document.createElement('small'); s.className = 'note'; s.textContent = ` → ${e.target}`; td.append(s); }
    const tdS = document.createElement('td'); tdS.className = 'num'; tdS.textContent = e.type === 'file' ? size(e.size) : '';
    const tdM = document.createElement('td'); tdM.textContent = when(e.mtime);
    const tdX = document.createElement('td'); tdX.className = `state-${e.state}`; tdX.textContent = e.way ? 'a way down' : (STATE_WORD[e.state] || '');
    if (e.state === 'changed' && e.index) tdX.title = `the index: ${size(e.index.size)}, ${when(e.index.mtime)}`;
    tr.append(td, tdS, tdM, tdX); tb.append(tr);
    const li = document.createElement('li');
    const gb = document.createElement('button'); gb.type = 'button'; gb.textContent = label; gb.disabled = !act;
    if (act) gb.addEventListener('click', act);
    gb.dataset.name = e.n;
    li.append(gb); grid.append(li);
    if (act && focused === e.n) (state.view === 'grid' ? gb : el).focus({ preventScroll: true });
  }
}

// ── open documents ───────────────────────────────────────────────────
const workspace = new Workspace();
let serial = 0;

function labelTab(tab) {
  const label = `${tab.host}:${tab.path}`;
  tab.button.textContent = `${tab.dirty ? '● ' : ''}${tab.host}:${tab.name}`;
  tab.button.setAttribute('aria-label', label + (tab.dirty ? ', unsaved changes' : ''));
  tab.button.title = label;
}

function selectTab(tab, focus = true) {
  workspace.select(tab);
  for (const pane of workspace.panes) {
    pane.el.classList.toggle('active', pane === workspace.active);
    for (const item of pane.tabs) {
      const selected = item === pane.selected;
      item.button.setAttribute('aria-selected', String(selected));
      item.button.tabIndex = selected ? 0 : -1;
      item.panel.hidden = !selected;
      if (!selected) item.panel.querySelector('audio,video')?.pause();
    }
  }
  if (focus) tab.button.focus();
}

// Keep panels mounted across tab switches (selection, scroll, undo, media).
// Only a layout change needs to move a document to another pane.
function drawWorkspace() {
  const container = $('panes');
  $('viewer').hidden = !workspace.tabs.length;
  container.dataset.layout = workspace.layout;
  for (const b of $('layouts').children) {
    b.disabled = workspace.tabs.length < 2 && b.dataset.layout !== 'single';
    b.setAttribute('aria-pressed', String(b.dataset.layout === workspace.layout));
  }
  workspace.panes.forEach((pane, index) => {
    if (!pane.el) {
      pane.el = document.createElement('section'); pane.el.className = 'pane';
      pane.list = document.createElement('div'); pane.list.setAttribute('role', 'tablist');
      pane.list.setAttribute('aria-label', `Pane ${index + 1}`);
      pane.list.setAttribute('aria-describedby', 'tab-help');
      pane.el.append(pane.list); container.append(pane.el);
    }
    for (const tab of pane.tabs) {
      if (tab.button.parentNode !== pane.list) pane.list.append(tab.button);
      if (tab.panel.parentNode !== pane.el) pane.el.append(tab.panel);
    }
  });
  for (const el of [...container.children]) if (!workspace.panes.some(pane => pane.el === el)) el.remove();
  if (workspace.active.selected) selectTab(workspace.active.selected);
  else $('main').focus();
}

function closeTab(tab) {
  if (!workspace.close(tab, t => confirm(`Discard unsaved changes to ${t.host}:${t.path}?`))) return;
  tab.observer.disconnect();
  tab.panel.querySelector('audio,video')?.pause();
  tab.button.remove(); tab.panel.remove();
  drawWorkspace();
}

function tabKey(e, tab) {
  const { tabs } = workspace.panes.find(pane => pane.tabs.includes(tab));
  const i = tabs.indexOf(tab);
  const target = { ArrowLeft: (i + tabs.length - 1) % tabs.length, ArrowRight: (i + 1) % tabs.length,
    Home: 0, End: tabs.length - 1 }[e.key];
  if (e.key === 'Delete') { e.preventDefault(); closeTab(tab); }
  else if (Number.isInteger(target)) { e.preventDefault(); selectTab(tabs[target]); }
}

function openFile(host, p, name, path) {
  const tab = workspace.open(host, p, name, path);
  if (tab.panel) { selectTab(tab); return; }
  const id = ++serial;
  const button = tab.button = document.createElement('button');
  button.type = 'button'; button.id = `tab-${id}`; button.setAttribute('role', 'tab');
  labelTab(tab);
  button.addEventListener('click', () => selectTab(tab));
  button.addEventListener('keydown', e => tabKey(e, tab));
  const panel = tab.panel = $('document').content.firstElementChild.cloneNode(true);
  panel.id = `panel-${id}`; panel.setAttribute('aria-labelledby', button.id);
  button.setAttribute('aria-controls', panel.id);
  panel.querySelector('h3').textContent = `${host}:${path}`;
  panel.querySelector('.close').addEventListener('click', () => closeTab(tab));
  for (const event of ['focusin', 'pointerdown']) panel.addEventListener(event, () => {
    if (workspace.active.selected !== tab) selectTab(tab, false);
  });
  tab.observer = new ResizeObserver(() => { if (panel.clientWidth) tab.view?.render(); });
  tab.observer.observe(panel);
  drawWorkspace();
  const info = panel.querySelector('.note');
  loadFile(tab, info).catch(e => { if (!tab.abort.signal.aborted) info.textContent = `✕ ${e.message}`; });
}

async function loadFile(tab, info) {
  const { host, p, name, panel } = tab;
  const { signal } = tab.abort;
  const dl = new URLSearchParams({ host, p });
  const download = panel.querySelector('a');
  download.href = `/api/download?${dl}`;
  const body = panel.querySelector('.viewer-body');
  const st = await api('/api/stat', { host, p }, { signal });
  if (signal.aborted) return;
  const announce = text => { if (workspace.active.selected === tab) say(text); };
  if (st.type !== 'file') { info.textContent = `${st.type}${st.target ? ' → ' + st.target : ''}`; return; }
  const view = st.viewer.view;
  info.textContent = `${size(st.size)}, modified ${when(st.mtime)}, ${st.viewer.kind}`;
  const inline = `/api/inline?${dl}`;
  if (view === 'image') { const img = document.createElement('img'); img.alt = name; img.src = inline; body.append(img); }
  else if (view === 'download') {
    const p_ = document.createElement('p'); p_.className = 'note';
    p_.textContent = 'This kind of file is not shown here yet: use Download to open it on your computer.';
    body.append(p_);
  }
  else if (view === 'audio' || view === 'video') { const m = document.createElement(view); m.controls = true; m.src = inline; m.setAttribute('aria-label', name); body.append(m); }
  else if (view === 'text' && st.size <= st.text_max) {
    const r = await fetch(`/api/bytes?${new URLSearchParams({ host, p, offset: 0, length: st.text_max })}`, { credentials: 'same-origin', signal });
    if (!r.ok) { info.textContent = `✕ ${(await r.json().catch(() => ({}))).error || r.status}`; return; }
    const raw = new Uint8Array(await r.arrayBuffer());
    if (signal.aborted) return;
    const { text, encoding, bom } = decode(raw);
    if (text === null) {
      info.textContent += `: its byte order mark says ${encoding}, and it is not: shown as hex`;
      tab.view = new HexView(body, raw.length, async (o, n) => raw.slice(o, o + n).buffer, { announce, label: `${host}:${tab.path}` });
      return;
    }
    const buf = new PieceTable(text);
    const lang = languageOf(name, buf.getLine(0));
    const ind = detectIndent(text);
    info.textContent += `; ${encoding}${bom ? ' with BOM' : ''}, ${detectEol(text)}, ${ind.kind === 'tabs' ? 'tabs' : ind.size + ' spaces'}, ${lang}, ${buf.lineCount} lines`;
    tab.view = new TextView(body, buf, new Highlighter(lang), { announce, label: `${host}:${tab.path}` });
    const loaded = r.headers.get('X-File-SHA256');
    if ((state.role === 'editor' || state.role === 'admin') && loaded && !editable(raw)) {
      info.textContent += '; not editable here: saving it would change bytes nobody touched';
    } else if ((state.role === 'editor' || state.role === 'admin') && loaded) {
      const btn = document.createElement('button');
      btn.type = 'button'; btn.textContent = 'Edit';
      Object.assign(tab, { text, encoding, bom, eol: detectEol(text), lang, loaded });
      btn.addEventListener('click', () => { btn.remove(); startEditing(body, tab); });
      download.after(btn);
    }
  } else {
    const fetchPage = async (offset, length) => {
      const r = await fetch(`/api/bytes?${new URLSearchParams({ host, p, offset, length })}`, { credentials: 'same-origin', signal });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || String(r.status));
      return r.arrayBuffer();
    };
    if (view === 'text') info.textContent += ': too big for the text view, shown as hex';
    tab.view = new HexView(body, st.size, fetchPage, { announce, label: `${host}:${tab.path}` });
  }
  announce(`Opened ${name} on ${host}`);
}

// ── editing (phase 2): the engine, then a save through the guarded write path, its diff shown first ─────────
function startEditing(body, f) {
  const editor = new Editor(f.text, { eol: f.eol === 'mixed' ? 'LF' : f.eol });
  const bar = document.createElement('div');
  bar.className = 'ed-bar';
  const state_ = document.createElement('span'); state_.className = 'note'; state_.setAttribute('role', 'status');
  const save = document.createElement('button'); save.type = 'button'; save.textContent = 'Save…';
  const findIn = Object.assign(document.createElement('input'), { type: 'search', placeholder: 'Find' });
  findIn.setAttribute('aria-label', 'Find');
  const replIn = Object.assign(document.createElement('input'), { type: 'text', placeholder: 'Replace with' });
  replIn.setAttribute('aria-label', 'Replace with');
  const re = Object.assign(document.createElement('input'), { type: 'checkbox' }), reLabel = document.createElement('label');
  reLabel.append(re, ' .*');
  reLabel.title = 'Regular expression';
  const cs = Object.assign(document.createElement('input'), { type: 'checkbox' }), csLabel = document.createElement('label');
  csLabel.append(cs, ' Aa');
  csLabel.title = 'Match case';
  const next = document.createElement('button'); next.type = 'button'; next.textContent = 'Next';
  const all = document.createElement('button'); all.type = 'button'; all.textContent = 'Replace all';
  bar.append(save, state_, findIn, reLabel, csLabel, next, replIn, all);
  const area = document.createElement('div'); area.className = 'viewer-body';
  body.replaceChildren(bar, area);
  body.classList.add('editing-body');
  const opts = () => ({ regex: re.checked, caseSensitive: cs.checked });
  const tell = kind => {
    if (kind === 'cursors') return;
    f.dirty = editor.dirty;
    state_.textContent = f.dirty ? 'Changed, not saved' : 'Saved';
    save.disabled = !f.dirty;
    labelTab(f);
  };
  const view = f.view = new EditView(area, editor, new Highlighter(f.lang), { announce: say, label: `${f.host}:${f.path}`, onCommand: cmd => {
    if (cmd === 'save') save.click(); else if (cmd === 'find') findIn.focus(); else if (cmd === 'replace') replIn.focus();
  } });
  editor.onChange(tell); tell();
  const guard = q => { try { editor.pattern(q, opts()); return true; } catch (e) { say(`Not a regular expression: ${e.message}`); return false; } };
  // a person's pattern runs in a Worker, stopped after a time, at most so many matches (find.js)
  const finder = new WorkerFinder(() => new Worker(new URL('./editor/find.js', import.meta.url), { type: 'module' }));
  const found = async () => {
    const before = editor.text;
    try {
      const r = await finder.find(before, findIn.value, opts());
      if (f.abort.signal.aborted || document.querySelector('dialog[open]')) return null;
      if (editor.text !== before) { say('The text changed during the search: search again'); return null; }
      if (r.capped) say(`More than ${r.matches.length} matches: only those`);
      return r.matches;
    } catch (e) { say(`✕ ${e.message}`); return null; }
  };
  next.addEventListener('click', async () => { if (!guard(findIn.value)) return; const all = await found();
    if (all) { say(editor.selectNext(all) ? 'Found' : 'Not found'); if (workspace.active.selected === f) view.focus(); } });
  findIn.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); next.click(); } });
  all.addEventListener('click', async () => { if (!guard(findIn.value)) return; const m = await found();
    if (m) say(`${editor.replaceMatches(m, replIn.value, opts())} replaced`); });
  save.addEventListener('click', () => reviewAndSave(editor, f));
  view.focus();
}

function reviewAndSave(editor, f) {
  const d = document.createElement('dialog');
  d.setAttribute('aria-labelledby', 'save-title');
  const h = document.createElement('h2'); h.id = 'save-title'; h.textContent = `Save ${f.host}:${f.path}?`;
  const pre = document.createElement('pre'); pre.className = 'diff';
  const ops = lineDiff(editor.original, editor.text);
  const how = document.createElement('p'); how.className = 'note';
  how.textContent = `Saved as ${f.encoding}${f.bom ? ' with a byte order mark' : ''}, ${f.eol === 'mixed' ? 'mixed line endings kept where they are, new lines LF' : f.eol + ' line endings'}, as the file came.`;
  if (!ops.length) pre.textContent = 'Nothing changed.';
  for (const o of ops) { const s = document.createElement('span'); s.className = o.kind === '+' ? 'add' : o.kind === '-' ? 'del' : '';
    s.textContent = `${o.kind} ${o.text}\n`; pre.append(s); }
  const note = document.createElement('p'); note.className = 'note'; note.setAttribute('role', 'status');
  const ok = document.createElement('button'); ok.type = 'button'; ok.textContent = 'Save';
  const cancel = document.createElement('button'); cancel.type = 'button'; cancel.textContent = 'Cancel';
  d.append(h, how, pre, note, ok, cancel);
  document.body.append(d);
  d.showModal();
  d.addEventListener('cancel', e => { if (f.saving) e.preventDefault(); });
  d.addEventListener('close', () => d.remove(), { once: true });
  cancel.addEventListener('click', () => d.close());
  const reviewed = editor.text;
  let managedOk = false;
  ok.addEventListener('click', async () => {
    if (f.saving || f.abort.signal.aborted || editor.text !== reviewed) return;
    let bytes;
    try { bytes = editor.encode(f.encoding, f.bom); } catch (e) { note.textContent = `✕ ${e.message}`; return; }
    f.saving = ok.disabled = cancel.disabled = true;
    note.textContent = 'Saving…';
    let r, res;
    try {
      r = await fetch('/api/write', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: f.host, p: f.p, sha256: f.loaded, content: b64(bytes), managed_ok: managedOk }) });
      res = await r.json();
      if (r.ok && (!res.sha256 || res.host !== f.host || res.p !== f.p)) throw new Error('Unexpected save response');
    } catch (e) {
      note.textContent = 'Could not confirm the save. Check the file before retrying.';
      return;
    } finally { f.saving = ok.disabled = cancel.disabled = false; }
    if (r.ok) {
      f.loaded = res.sha256;
      editor.markSaved(); d.close();
      say(`Saved ${f.name} on ${f.host}${res.backup ? '; the old file is in the trash' : ''}`);
      return;
    }
    if (r.status === 409 && res.managed) { managedOk = true; note.textContent = `! ${res.error}`; ok.textContent = 'Save anyway'; return; }   // managed, or the controller could not say
    if (r.status === 409 && res.conflict) { note.textContent = `✕ Someone changed the file on ${f.host} since you opened it. Copy your changes, reopen it, and edit again.`; return; }
    note.textContent = `✕ ${res.error || r.status}`;
  });
}

function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

// ── search: StorageForge's ───────────────────────────────────────────
async function search(q) {
  const scope = $('search-scope').value;
  const params = { q: /[*?[]/.test(q) ? q : `*${q}*`, limit: 100 };
  if (scope !== 'all' && state.host) params.host = state.host;
  if (scope === 'here' && state.folder && state.folder.path !== '/') params.under = state.folder.path;
  const gen = beginNavigation();
  renderStatus(''); $('results-note').textContent = 'Searching…';
  $('folder').hidden = true; $('results').hidden = false;
  $('results-title').textContent = `Search results for ${q}`;
  const ul = $('results-list'); ul.replaceChildren();
  let res;
  try { res = await api('/api/search', params, { signal: state.abort.signal }); }
  catch (e) {
    if (gen === state.gen) $('results-note').textContent = `✕ ${e.message}`;
    return;
  }
  if (gen !== state.gen) return;
  $('results-note').textContent = `${res.results.length} found in the index${res.more ? ', more not shown' : ''}${res.hidden ? `; ${res.hidden} hidden by your access rules` : ''}.`;
  for (const r of res.results) {
    const li = document.createElement('li');
    const b = document.createElement('button'); b.type = 'button'; b.className = 'open';
    b.textContent = `${r.host}:${r.path}${r.type === 'dir' ? '/' : ''}`;
    b.addEventListener('click', () => {
      if (r.type === 'dir') go(r.host, r.p);
      else openFile(r.host, r.p, r.name, r.path);
    });
    const s = document.createElement('small'); s.className = 'note'; s.textContent = ` ${r.type === 'file' ? size(r.size) : r.type}, ${when(r.mtime)}`;
    li.append(b, s); ul.append(li);
  }
  say($('results-note').textContent);
}

// ── routing and keys ─────────────────────────────────────────────────
function route() {
  const m = /^#\/h\/([^/]+)\/([A-Za-z0-9_-]+)$/.exec(location.hash);
  if (m) openFolder(decodeURIComponent(m[1]), m[2]);
}

function setView(v) {
  state.view = v; localStorage.setItem('sff.view', v);
  $('view-list').setAttribute('aria-pressed', String(v === 'list')); $('view-grid').setAttribute('aria-pressed', String(v === 'grid'));
  if (state.folder) { $('entries').hidden = v !== 'list'; $('grid').hidden = v !== 'grid'; }
}

async function start() {
  try {
    const me = await api('/api/whoami');
    $('who').textContent = `${me.name || me.username} (${me.role})`;
    state.role = me.role;
  } catch (e) { $('who').textContent = e.message; return; }
  fetch('/brand.json').then(r => r.json()).then(b => { if (b.display_name) { $('brand').textContent = b.display_name; $('brand').hidden = false; } }).catch(() => {});
  const hosts = await loadHosts().catch(e => { renderStatus(`✕ ${e.message}`); return []; });
  $('search').addEventListener('submit', e => { e.preventDefault(); const q = $('q').value.trim(); if (q) search(q); });
  $('view-list').addEventListener('click', () => setView('list'));
  $('view-grid').addEventListener('click', () => setView('grid'));
  $('recheck').addEventListener('click', () => { if (state.folder) { renderStatus(`Checking on ${state.host}…`); verify(beginNavigation(), true); } });
  for (const button of $('layouts').children) button.addEventListener('click', () => {
    workspace.arrange(button.dataset.layout); drawWorkspace();
  });
  window.addEventListener('beforeunload', e => {
    if (workspace.dirty) { e.preventDefault(); e.returnValue = true; }
  });
  document.addEventListener('keydown', e => {
    if (e.defaultPrevented || e.isComposing || document.querySelector('dialog[open]')) return;
    if (e.key === 'F6' && workspace.tabs.length) {
      e.preventDefault();
      const other = workspace.panes.find(pane => pane !== workspace.active);
      selectTab(other?.selected || workspace.active.selected);
      return;
    }
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) || document.activeElement.getAttribute('role') === 'textbox';
    if (e.key === '/' && !typing) { e.preventDefault(); $('q').focus(); }
    if (e.key === 'Escape' && $('viewer').contains(e.target)) workspace.active.selected?.button.focus();
    if (((e.altKey && !e.ctrlKey && e.key === 'ArrowUp') || (e.key === 'Backspace' && !typing)) && state.folder && state.folder.crumbs.length > 1) {
      e.preventDefault(); go(state.host, state.folder.crumbs[state.folder.crumbs.length - 2].p);
    }
  });
  setView(state.view);
  window.addEventListener('hashchange', route);
  if (location.hash) route();
  else if (hosts.length) go(hosts[0].name, B64_ROOT);
}

start();
