// SF Files' page: one library of every managed host. A folder renders at once from StorageForge's index, then that one folder is
// checked on its host and the view is corrected in place (new, gone, changed), with when the index last saw it. Search is
// StorageForge's. A file is opened from its host, one at a time. No library, nothing from another site; content is only ever set as
// text. Routes: #/h/<host>/<p> for a folder, #/s/<query> for a search.
import { PieceTable, decode, detectEol, detectIndent } from './editor/buffer.js';
import { Highlighter, languageOf } from './editor/highlight.js';
import { TextView } from './editor/view.js';
import { HexView } from './editor/hex.js';
import { Editor, editable, lineDiff } from './editor/editor.js';
import { EditView } from './editor/editview.js';
import { WorkerFinder } from './editor/find.js';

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
async function loadHosts() {
  const data = await api('/api/hosts');
  const ul = $('hosts'); ul.replaceChildren();
  const note = $('index-state');
  note.hidden = data.index === 'ok';
  note.textContent = data.index === 'ok' ? '' : 'The index is not answering: folders can still be checked live, and search is unavailable.';
  for (const h of data.hosts) {
    const li = document.createElement('li');
    const b = document.createElement('button');
    b.type = 'button';
    b.dataset.host = h.name;
    const name = document.createElement('span'); name.textContent = h.name;
    const small = document.createElement('small');
    small.textContent = h.indexed ? `scanned ${ago(h.scanned_at)}` : 'not in the index';
    b.append(name, small);
    b.addEventListener('click', () => go(h.name, B64_ROOT));
    li.append(b); ul.append(li);
  }
  if (!data.hosts.length) { const li = document.createElement('li'); li.className = 'note'; li.textContent = 'No host is open to you: an admin adds a rule.'; ul.append(li); }
  return data.hosts;
}

// ── a folder ─────────────────────────────────────────────────────────
function go(host, p) { location.hash = `#/h/${encodeURIComponent(host)}/${p}`; }

async function openFolder(host, p) {
  state.host = host; state.p = p; state.gen += 1;
  const gen = state.gen;
  if (state.abort) state.abort.abort();
  state.abort = new AbortController();
  for (const b of document.querySelectorAll('.hosts button')) b.setAttribute('aria-current', String(b.dataset.host === host));
  $('results').hidden = true; $('folder').hidden = false;
  closeViewer();
  let folder = state.prefetched.get(`${host}/${p}`);
  try {
    if (!folder) folder = await api('/api/folder', { host, p }, { signal: state.abort.signal });
  } catch (e) {
    if (e.name === 'AbortError') return;
    renderStatus(`✕ ${e.message}`); $('entries').tBodies[0].replaceChildren(); return;
  }
  if (gen !== state.gen) return;
  state.folder = folder;
  renderCrumbs(host, folder.crumbs);
  renderEntries(folder.entries, folder.p);
  const idx = folder.index;
  renderStatus(idx.state === 'ok' ? `From the index, scanned ${ago(idx.scanned_at)}. Checking on ${host}…`
    : idx.state === 'not-indexed' ? `Not in the index. Checking on ${host}…` : `The index is not answering. Checking on ${host}…`);
  document.title = `${folder.path} on ${host}`;
  setTimeout(() => { if (gen === state.gen) verify(gen, false); }, VERIFY_AFTER);
}

async function verify(gen, fresh) {
  let res;
  try {
    res = await api('/api/verify', { host: state.host, p: state.p, gen, tab: TAB, fresh: fresh ? 1 : '' }, { signal: state.abort.signal });
  } catch (e) {
    if (e.name === 'AbortError' || (e.data && e.data.cancelled)) return;
    if (gen === state.gen) renderStatus(`✕ Could not check: ${e.message}`);
    return;
  }
  if (gen !== state.gen) return;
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
  if (e.type === 'dir') return () => go(state.host, p);
  if (e.state === 'gone') return null;
  return () => openFile(state.host, p, e.name);
}

function prefetch(e, parentP) {
  if (e.type !== 'dir') return;
  const p = b64join(parentP, e.n), key = `${state.host}/${p}`;
  if (state.prefetched.has(key)) return;
  api('/api/folder', { host: state.host, p }).then(f => {
    state.prefetched.set(key, f);
    if (state.prefetched.size > 50) state.prefetched.delete(state.prefetched.keys().next().value);
  }).catch(() => {});
}

function renderEntries(entries, parentP) {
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
    el.textContent = label;
    if (e.type === 'dir') {
      let t = null;
      el.addEventListener('pointerenter', () => { t = setTimeout(() => prefetch(e, parentP), PREFETCH_AFTER); });
      el.addEventListener('pointerleave', () => clearTimeout(t));
      el.addEventListener('focus', () => prefetch(e, parentP));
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
    li.append(gb); grid.append(li);
  }
}

// ── one file ─────────────────────────────────────────────────────────
function closeViewer() { $('viewer').hidden = true; $('viewer-body').replaceChildren(); }

async function openFile(host, p, name) {
  const v = $('viewer'); v.hidden = false;
  $('viewer-title').textContent = name;
  $('viewer-info').textContent = 'Opening…';
  const dl = new URLSearchParams({ host, p });
  $('viewer-download').href = `/api/download?${dl}`;
  const body = $('viewer-body'); body.replaceChildren();
  let st;
  try { st = await api('/api/stat', { host, p }); } catch (e) { $('viewer-info').textContent = `✕ ${e.message}`; return; }
  if (st.type !== 'file') { $('viewer-info').textContent = `${st.type}${st.target ? ' → ' + st.target : ''}`; return; }
  const view = st.viewer.view;
  $('viewer-info').textContent = `${size(st.size)}, modified ${when(st.mtime)}, ${st.viewer.kind}`;
  const inline = `/api/inline?${dl}`;
  if (view === 'image') { const img = document.createElement('img'); img.alt = name; img.src = inline; body.append(img); }
  else if (view === 'download') {
    const p_ = document.createElement('p'); p_.className = 'note';
    p_.textContent = 'This kind of file is not shown here yet: use Download to open it on your computer.';
    body.append(p_);
  }
  else if (view === 'audio' || view === 'video') { const m = document.createElement(view); m.controls = true; m.src = inline; m.setAttribute('aria-label', name); body.append(m); }
  else if (view === 'text' && st.size <= st.text_max) {
    const r = await fetch(`/api/bytes?${new URLSearchParams({ host, p, offset: 0, length: st.text_max })}`, { credentials: 'same-origin' });
    if (!r.ok) { $('viewer-info').textContent = `✕ ${(await r.json().catch(() => ({}))).error || r.status}`; return; }
    const raw = new Uint8Array(await r.arrayBuffer());
    const { text, encoding, bom } = decode(raw);
    if (text === null) {
      $('viewer-info').textContent += `: its byte order mark says ${encoding}, and it is not: shown as hex`;
      new HexView(body, raw.length, async (o, n) => raw.slice(o, o + n).buffer, { announce: say, label: name }).el.focus();
      return;
    }
    const buf = new PieceTable(text);
    const lang = languageOf(name, buf.getLine(0));
    const ind = detectIndent(text);
    $('viewer-info').textContent += `; ${encoding}${bom ? ' with BOM' : ''}, ${detectEol(text)}, ${ind.kind === 'tabs' ? 'tabs' : ind.size + ' spaces'}, ${lang}, ${buf.lineCount} lines`;
    new TextView(body, buf, new Highlighter(lang), { announce: say, label: name }).el.focus();
    const loaded = r.headers.get('X-File-SHA256');
    if ((state.role === 'editor' || state.role === 'admin') && loaded && !editable(raw)) {
      $('viewer-info').textContent += '; not editable here: saving it would change bytes nobody touched';
    } else if ((state.role === 'editor' || state.role === 'admin') && loaded) {
      const btn = document.createElement('button');
      btn.type = 'button'; btn.textContent = 'Edit';
      btn.addEventListener('click', () => { btn.remove(); startEditing(body, { host, p, name, text, encoding, bom, eol: detectEol(text), lang, loaded, indent: ind }); });
      $('viewer-download').after(btn);
    }
  } else {
    const fetchPage = async (offset, length) => {
      const r = await fetch(`/api/bytes?${new URLSearchParams({ host, p, offset, length })}`, { credentials: 'same-origin' });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || String(r.status));
      return r.arrayBuffer();
    };
    if (view === 'text') $('viewer-info').textContent += ': too big for the text view, shown as hex';
    new HexView(body, st.size, fetchPage, { announce: say, label: name }).el.focus();
  }
  say(`Opened ${name}`);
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
  body.style.height = 'auto';
  const opts = () => ({ regex: re.checked, caseSensitive: cs.checked });
  const tell = () => { state_.textContent = editor.dirty ? 'Changed, not saved' : 'Saved'; };
  const view = new EditView(area, editor, new Highlighter(f.lang), { announce: say, label: f.name, onCommand: cmd => {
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
      if (editor.text !== before) { say('The text changed during the search: search again'); return null; }
      if (r.capped) say(`More than ${r.matches.length} matches: only those`);
      return r.matches;
    } catch (e) { say(`✕ ${e.message}`); return null; }
  };
  next.addEventListener('click', async () => { if (!guard(findIn.value)) return; const all = await found();
    if (all) { say(editor.selectNext(all) ? 'Found' : 'Not found'); view.focus(); } });
  findIn.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); next.click(); } });
  all.addEventListener('click', async () => { if (!guard(findIn.value)) return; const m = await found();
    if (m) say(`${editor.replaceMatches(m, replIn.value, opts())} replaced`); });
  save.addEventListener('click', () => reviewAndSave(editor, f, tell));
  view.focus();
}

function reviewAndSave(editor, f, tell) {
  const d = document.createElement('dialog');
  d.setAttribute('aria-labelledby', 'save-title');
  const h = document.createElement('h2'); h.id = 'save-title'; h.textContent = `Save ${f.name} on ${f.host}?`;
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
  cancel.addEventListener('click', () => { d.close(); d.remove(); });
  let managedOk = false;
  ok.addEventListener('click', async () => {
    let bytes;
    try { bytes = editor.encode(f.encoding, f.bom); } catch (e) { note.textContent = `✕ ${e.message}`; return; }
    ok.setAttribute('aria-busy', 'true');
    const r = await fetch('/api/write', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: f.host, p: f.p, sha256: f.loaded, content: b64(bytes), managed_ok: managedOk }) });
    ok.removeAttribute('aria-busy');
    const res = await r.json().catch(() => ({}));
    if (r.ok) { f.loaded = res.sha256; editor.markSaved(); tell(); d.close(); d.remove(); say(`Saved${res.backup ? '; the old file is in the trash' : ''}`); return; }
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
  $('folder').hidden = true; closeViewer(); $('results').hidden = false;
  $('results-title').textContent = `Search results for ${q}`;
  const ul = $('results-list'); ul.replaceChildren();
  let res;
  try { res = await api('/api/search', params); } catch (e) { $('results-note').textContent = `✕ ${e.message}`; return; }
  $('results-note').textContent = `${res.results.length} found in the index${res.more ? ', more not shown' : ''}${res.hidden ? `; ${res.hidden} hidden by your access rules` : ''}.`;
  for (const r of res.results) {
    const li = document.createElement('li');
    const b = document.createElement('button'); b.type = 'button'; b.className = 'open';
    b.textContent = `${r.host}:${r.path}${r.type === 'dir' ? '/' : ''}`;
    b.addEventListener('click', () => {
      if (r.type === 'dir') go(r.host, r.p);
      else { go(r.host, r.parent); setTimeout(() => openFile(r.host, r.p, r.name), 50); }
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
  $('recheck').addEventListener('click', () => { if (state.host) { renderStatus(`Checking on ${state.host}…`); verify(state.gen, true); } });
  $('viewer-close').addEventListener('click', () => { closeViewer(); $('main').focus(); });
  document.addEventListener('keydown', e => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) || document.activeElement.getAttribute('role') === 'textbox';
    if (e.key === '/' && !typing) { e.preventDefault(); $('q').focus(); }
    if (e.key === 'Escape' && !$('viewer').hidden) { closeViewer(); $('main').focus(); }
    if (((e.altKey && e.key === 'ArrowUp') || (e.key === 'Backspace' && !typing)) && state.folder && state.folder.crumbs.length > 1) {
      e.preventDefault(); go(state.host, state.folder.crumbs[state.folder.crumbs.length - 2].p);
    }
  });
  setView(state.view);
  window.addEventListener('hashchange', route);
  if (location.hash) route();
  else if (hosts.length) go(hosts[0].name, B64_ROOT);
}

start();
