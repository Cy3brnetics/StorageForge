'use strict';
/* The kernel every page shares (UX-10, 11 and 23 of the UI audit of 2026-11-04): the one api() call, dialogs in place of confirm(), alert()
   and prompt(), a live region and toasts that say what happened, and a busy state. DOM APIs only and no third-party code, so it runs under
   the strict 'self' CSP. Loaded after session.js on the main page, the planner, /manage and /search. Only this file and session.js call
   fetch(): tests/test_ui_kernel.py fails when another script does. */

/* ── a tiny element builder, private to the kernel ───────────────── */
function sfNode(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'spellcheck') { e.spellcheck = !!v; continue; }          // false has to be set, not skipped
    if (v === false || v == null) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
    else if (k in e && k !== 'list' && k !== 'form') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) e.append(kid);
  return e;
}
let sfSeq = 0;

/* ── the operator's own name (white label) ───────────────────────── */
/* The server writes the display name an admin gave this install into <meta name="sf-brand"> (branding.py). With none set there is no name
   anywhere: no placeholder, and the tab title is the page alone. sfDocTitle(site, 'Workloads') gives "site · Workloads · Name". */
function sfBrandName() {
  return document.querySelector('meta[name="sf-brand"]')?.content?.trim() || '';
}
function sfDocTitle(...parts) {
  return [...parts, sfBrandName()].filter((p) => p != null && String(p).trim()).join(' · ');
}
let sfUserName = '';              // the pages set this when they know who is signed in: it only lets a password manager fill the right account

/* ── latest answer wins (UX-12) ──────────────────────────────────── */
/* `const fresh = latest('search')` when a request starts and `if (!fresh()) return` after each await, so a slow answer never lands on top
   of the one asked for after it, and never changes state the newer one has already set. */
const LATEST = {};
function latest(key) {
  const n = LATEST[key] = (LATEST[key] || 0) + 1;
  return () => LATEST[key] === n;
}

/* ── busy and announced ──────────────────────────────────────────── */
/* A busy element says so (aria-busy, and a spinner on a button) and cannot be clicked again meanwhile. It is not `disabled`, because a
   disabled button cannot take focus back when a dialog it opened closes, and a keyboard user would lose their place. */
function busy(el, on = true) {
  if (!el) return;
  if (on) {
    el.setAttribute('aria-busy', 'true');
    if (el.tagName === 'BUTTON') el.setAttribute('aria-disabled', 'true');
  } else {
    el.removeAttribute('aria-busy');
    if (el.tagName === 'BUTTON') el.removeAttribute('aria-disabled');
  }
}
/* A click handler that shows its button busy while an async handler runs, and ignores a second click meanwhile (UX-11). */
function sfOnClick(button, handler) {
  button.addEventListener('click', (ev) => {
    if (button.getAttribute('aria-busy') === 'true') return;
    const r = handler(ev);
    if (r && typeof r.then === 'function') { busy(button, true); r.finally(() => busy(button, false)); }       // finally() passes a failure on, so it is still reported
  });
  return button;
}
async function withBusy(el, work) {
  busy(el, true);
  try { return await work(); } finally { busy(el, false); }
}

let sfLive = null;
function announce(message) {      // for a screen reader: what just happened, without moving focus
  if (!sfLive) { sfLive = sfNode('div', { class: 'sf-live', role: 'status', 'aria-live': 'polite' }); document.body.append(sfLive); }
  sfLive.textContent = '';
  setTimeout(() => { sfLive.textContent = message; }, 50);        // clearing first makes the same message read again
}

function notify(message, kind = 'info') {        // a toast. An error stays until it is dismissed; anything else goes after a few seconds
  let box = document.getElementById('sf-toasts');
  if (!box) { box = sfNode('div', { id: 'sf-toasts', class: 'sf-toasts' }); document.body.append(box); }
  const t = sfNode('div', { class: `sf-toast ${kind}`, role: kind === 'error' ? 'alert' : 'status' }, sfNode('span', {}, String(message)));
  if (kind === 'error') t.append(sfNode('button', { type: 'button', class: 'sf-btn ghost', onclick: () => t.remove() }, 'Dismiss'));
  else setTimeout(() => t.remove(), 4200);
  box.append(t);
}

const toast = (message, kind) => notify(message, kind);          // the name the main page's scripts already use

/* ── a list that is cut says so (UX-13) ───────────────────────────── */
/* sfMoreList(items, render, { limit = 12, label, tag = 'div', className }) shows the first `limit` items and, when there are more, a real
   button "Show N more" that shows the rest in place and then reads "Show fewer". render(item, index) returns a Node. Items are only ever
   built with DOM calls, so a name that a host reports as `<b>x</b>` stays text. The button is never replaced, so focus stays on it, and
   aria-expanded and aria-controls say what it does. `label` names the things ("findings") for the screen reader's announcement. `tag` is the
   element that holds the items ('ul' or 'ol' when render() returns <li>) and `className` goes on it. The rest is built on the first
   expansion only. */
function sfMoreList(items, render, { limit = 12, label = '', tag = 'div', className = '' } = {}) {
  const all = Array.from(items || []);
  const cut = Math.max(0, limit | 0);
  const box = sfNode(tag, { class: className, id: `sf-more-${++sfSeq}` });
  box.append(...all.slice(0, cut).map((item, i) => render(item, i)));
  const wrap = sfNode('div', { class: 'sf-more' }, box);
  if (all.length <= cut) return wrap;
  const hidden = all.length - cut;
  const noun = label ? ` ${label}` : '';
  let rest = null, open = false;
  const button = sfNode('button', { type: 'button', class: 'sf-btn ghost sf-more-btn', 'aria-expanded': 'false', 'aria-controls': box.id }, `Show ${hidden} more`);
  button.addEventListener('click', () => {
    open = !open;
    if (open) {
      rest = rest || all.slice(cut).map((item, i) => render(item, cut + i));
      box.append(...rest);
    } else {
      for (const node of rest) node.remove();
      button.scrollIntoView?.({ block: 'nearest' });          // the list got shorter above the button: keep it in sight
    }
    button.setAttribute('aria-expanded', String(open));
    button.textContent = open ? 'Show fewer' : `Show ${hidden} more`;
    announce(open ? `Showing all ${all.length}${noun}` : `Showing the first ${cut} of ${all.length}${noun}`);
  });
  wrap.append(button);
  return wrap;
}

/* ── what a URL says (UX-08) ──────────────────────────────────────── */
/* A page's place is in its URL after the #: #/map/firewall?host=nas. sfParseHash() reads that form; the old forms (#host=nas&tab=changes,
   #overview@atlas) come back with `parts` empty and `legacy` true, for the page to read as it always did. sfPushHash() makes a step of
   its own in the history, so Back goes where the person was, and sfReplaceHash() tidies the URL without one. */
function sfParseHash(hash = location.hash) {
  const h = hash.replace(/^#/, '');
  if (!h.startsWith('/')) return { parts: [], q: new URLSearchParams(h.includes('=') ? h : ''), legacy: !!h, raw: h };
  const cut = h.indexOf('?');
  const path = cut < 0 ? h.slice(1) : h.slice(1, cut);
  const parts = path.split('/').filter(Boolean).map((p) => { try { return decodeURIComponent(p); } catch { return p; } });
  return { parts, q: new URLSearchParams(cut < 0 ? '' : h.slice(cut + 1)), legacy: false, raw: h };
}
function sfFormatHash(parts, params = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== '' && v != null) q.set(k, v);
  const qs = q.toString();
  return '#/' + parts.map(encodeURIComponent).join('/') + (qs ? `?${qs}` : '');
}
const sfSameHash = (a, b) => new URL(a, location.href).hash === new URL(b, location.href).hash;
function sfPushHash(hash) { if (!sfSameHash(hash, location.hash)) history.pushState(null, '', location.pathname + location.search + hash); }
function sfReplaceHash(hash) { if (!sfSameHash(hash, location.hash)) history.replaceState(null, '', location.pathname + location.search + hash); }

/* ── work that is not saved: one rule for every editor (UX-15) ───── */
/* An editor says when it holds work nobody has saved: sfUnsaved({ id, label, dirty(), kept }). `kept: true` means it already keeps its own draft in
   this browser (Compose, the map's staged steps, a change plan, the planner), so leaving the page loses nothing and nothing is asked. For any
   other, the one beforeunload below asks before the page goes away, and if the session ends first sfLostWork() leaves a note for the sign-in
   page that names what was kept and what could not be. */
const SF_UNSAVED = [];
function sfUnsaved(spec) { SF_UNSAVED.push(spec); }
window.addEventListener('beforeunload', (ev) => { if (SF_UNSAVED.some((u) => !u.kept && u.dirty())) ev.preventDefault(); });
function sfLostWork() {          // session.js calls this just before it empties the page
  const dirty = SF_UNSAVED.filter((u) => u.dirty());
  if (!dirty.length) return;
  try { localStorage.setItem('sf.lostwork', JSON.stringify({ at: Date.now(), kept: dirty.filter((u) => u.kept).map((u) => u.label), lost: dirty.filter((u) => !u.kept).map((u) => u.label) })); } catch { /* storage blocked */ }
}
/* A draft kept in this browser belongs to the person who wrote it, so another account on the same browser never sees it. */
function sfStash(key, value, user) {
  try {
    if (value == null || value === '' || (Array.isArray(value) && !value.length)) localStorage.removeItem(key);
    else localStorage.setItem(key, JSON.stringify({ user: user || '', value }));
  } catch { /* storage blocked: the draft lasts until the page does */ }
}
function sfRecall(key, fallback, user) {
  try {
    const got = JSON.parse(localStorage.getItem(key) || 'null');
    return got && got.user === (user || '') ? got.value : fallback;
  } catch { return fallback; }
}

/* ── preferences: kept in this browser, for the person who chose them ── */
/* Theme, density and reduced motion are how this browser shows the page, not something the server needs to know, so they live in localStorage
   through sfStash(), one key per account (sf.prefs.<name>) and so never leak to another account on the same browser. The choice becomes an
   attribute of <html>: data-theme (tokens.css already follows it), data-density and data-motion (components.css and style.css). It is applied
   the moment the kernel loads, from the account last seen here, and again once /api/me says who is signed in. The dialog is in chrome.js. */
const SF_PREF_CHOICES = { tools: ['simple', 'advanced'], theme: ['system', 'light', 'dark'], density: ['comfortable', 'compact'], motion: ['system', 'reduce'], landing: ['map', 'datacenter'] };   // landing: chrome.js
const sfPrefKey = (user) => `sf.prefs.${user}`;
function sfPrefsRead(user) {
  const got = sfRecall(sfPrefKey(user), {}, user), out = {};
  for (const [name, choices] of Object.entries(SF_PREF_CHOICES)) out[name] = choices.includes(got && got[name]) ? got[name] : choices[0];
  return out;
}
function sfPrefsApply(prefs) {
  const root = document.documentElement;
  const set = (name, value, normal) => { if (value === normal) delete root.dataset[name]; else root.dataset[name] = value; };
  set('theme', prefs.theme, 'system');
  set('tools', prefs.tools || 'simple', 'simple');
  set('density', prefs.density, 'comfortable');
  set('motion', prefs.motion, 'system');
  document.dispatchEvent(new CustomEvent('sf:prefs', { detail: prefs }));          // a canvas that read the colours once reads them again
}
function sfPrefsSave(prefs, user) {
  const kept = Object.fromEntries(Object.entries(prefs).filter(([name, value]) => value !== SF_PREF_CHOICES[name][0]));
  sfStash(sfPrefKey(user), Object.keys(kept).length ? kept : '', user);          // all defaults: nothing to remember
  try { localStorage.setItem('sf.prefs.who', user); } catch { /* storage blocked */ }
}
const sfReducedMotion = () => document.documentElement.dataset.motion === 'reduce' || matchMedia('(prefers-reduced-motion: reduce)').matches;
(() => {
  let who = '';
  try { who = localStorage.getItem('sf.prefs.who') || ''; } catch { /* storage blocked */ }
  if (who) sfPrefsApply(sfPrefsRead(who));          // before anything is drawn
})();

/* ── one way to show a time and a size (UX-16) ───────────────────── */
/* A time is shown in local time, because that is the clock a person is reading, with its UTC form on hover (title) for matching it against a
   host's own logs. Times come as seconds since the epoch. fmtTime() is the text, timeEl() the <time> element that carries the hover, fmtDate()
   the day, fmtClock() the time of day, and fmtAgo() "5 min ago" or "in 2 h". Sizes are binary units (KiB, MiB) from fmtBytes(). */
const sfPad = (n) => String(n).padStart(2, '0');
function fmtDate(ts) {
  if (ts == null || ts === '') return '';
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${sfPad(d.getMonth() + 1)}-${sfPad(d.getDate())}`;
}
function fmtClock(ts) {
  if (ts == null || ts === '') return '';
  const d = new Date(ts * 1000);
  return `${sfPad(d.getHours())}:${sfPad(d.getMinutes())}:${sfPad(d.getSeconds())}`;
}
function fmtTime(ts, { seconds = false } = {}) {
  if (ts == null || ts === '') return '';
  return `${fmtDate(ts)} ${fmtClock(ts).slice(0, seconds ? 8 : 5)}`;
}
function fmtUtc(ts) {
  if (ts == null || ts === '') return '';
  return `${new Date(ts * 1000).toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}
function timeEl(ts, opts) {
  const t = document.createElement('time');
  if (ts == null || ts === '') return t;
  t.dateTime = new Date(ts * 1000).toISOString();
  t.title = fmtUtc(ts);
  t.textContent = fmtTime(ts, opts);
  return t;
}
function fmtAgo(ts, { never = 'never' } = {}) {
  if (!ts) return never;
  const s = Math.round(Date.now() / 1000 - ts), a = Math.abs(s);
  const t = a < 90 ? `${a} s` : a < 5400 ? `${Math.round(a / 60)} min` : a < 129600 ? `${Math.round(a / 3600)} h` : a < 5184000 ? `${Math.round(a / 86400)} days`
    : a < 63072000 ? `${Math.round(a / 2592000)} months` : `${Math.round(a / 31536000)} years`;
  return s >= 0 ? `${t} ago` : `in ${t}`;
}
function fmtBytes(n) {
  if (n == null || n === '') return '—';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']; let v = Number(n), i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i < 2 ? 0 : 2)} ${u[i]}`;
}

/* ── one place for keyboard shortcuts (UX-40, UX-41, UX-20) ──────── */
/* Every global shortcut declares itself with sfShortcut(), and the one listener below applies the one rule for "someone is typing": a
   shortcut does not act inside a text field or under an open dialog, and not with Ctrl, Alt or Meta held, unless it says it may. Typing a
   path starts with a slash, so a shortcut that took `/` from anywhere took it from the path, and from a password in the confirm dialog.
   A shortcut declares what it is for, so the list of them (sfShortcuts()) can be shown to a person. A widget's own keys, on its own
   element, are not global shortcuts and stay where they are. tests/test_ui_kernel.py fails when a script registers a keydown on the
   document itself. */
const inField = (ev) => !!ev.target.closest?.('input, textarea, select, [contenteditable]');
const dialogOpen = () => !!document.querySelector('dialog[open]');
const typing = (ev) => inField(ev) || dialogOpen();
const plain = (ev) => !(ev.ctrlKey || ev.metaKey || ev.altKey || ev.isComposing);
const SF_SHORTCUTS = [];

/* { id, key, mods, label, where, fields, dialogs, when(ev), run(ev) }. mods: 'none' (no Ctrl, Alt or Meta; Shift may be held, as a slash
   needs it on some keyboards), 'shift' (Shift and nothing else), 'mod' (Ctrl or Meta, with Shift as it likes, no Alt) or 'any'.
   fields and dialogs let it act inside a text field or under an open dialog. run() may return false to say it found nothing to do,
   and the next shortcut for the key gets it; anything else is the key taken. */
function sfShortcut({ id, key, mods = 'none', label, where = 'Anywhere on the page', fields = false, dialogs = false, when = null, run }) {
  const spec = { id, key, mods, label, where, fields, dialogs, when, run };
  SF_SHORTCUTS.push(spec);
  return spec;
}
function sfShortcuts() { return SF_SHORTCUTS.map(({ id, key, mods, label, where }) => ({ id, key, mods, label, where })); }
function sfModsOk(mods, ev) {
  const mod = ev.ctrlKey || ev.metaKey;
  if (mods === 'any') return true;
  if (mods === 'shift') return ev.shiftKey && !mod && !ev.altKey;
  if (mods === 'mod') return mod && !ev.altKey;
  return !mod && !ev.altKey;
}
document.addEventListener('keydown', (ev) => {
  if (ev.isComposing || typeof ev.key !== 'string') return;
  const typingNow = inField(ev), dialogNow = dialogOpen();
  for (const sc of SF_SHORTCUTS) {
    if (ev.key.toLowerCase() !== sc.key.toLowerCase() || !sfModsOk(sc.mods, ev)) continue;
    if ((typingNow && !sc.fields) || (dialogNow && !sc.dialogs)) continue;
    if (sc.when && !sc.when(ev)) continue;
    if (sc.run(ev) !== false) return;
  }
});

/* ── dialogs ─────────────────────────────────────────────────────── */
function sfModal(content, labelledby) {          // a native modal <dialog>: focus stays inside, Escape closes it, and focus goes back to where it was
  const opener = document.activeElement;
  const dlg = sfNode('dialog', { class: 'sf-dialog', 'aria-labelledby': labelledby });
  dlg.append(content);
  document.body.append(dlg);
  dlg.addEventListener('close', () => { dlg.remove(); if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus(); });
  dlg.showModal();
  return dlg;
}

/* confirmDialog({ title, body, items, confirm, cancel, danger, typed }) → Promise<boolean>.
   `title` is the question and `body` says what will happen (paragraphs split on a blank line); `items` lists what is affected; `confirm` is a
   verb, not "OK". `danger` makes the button red and puts focus on Cancel. `typed` is a name the person must type before the button works,
   for what cannot be undone. Every string is shown as text, so a path or a host name from a machine cannot become markup. */
function confirmDialog({ title, body = '', items = [], confirm = 'OK', cancel = 'Cancel', danger = false, typed = '' }) {
  return new Promise((resolve) => {
    const id = `sf-dlg-${++sfSeq}`;
    let answer = false;
    const ok = sfNode('button', { type: 'submit', class: `sf-btn ${danger ? 'danger' : 'pri'}` }, confirm);
    const no = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, cancel);
    const typedInput = typed ? sfNode('input', { type: 'text', autocomplete: 'off', spellcheck: false }) : null;
    const form = sfNode('form', { method: 'dialog' },
      sfNode('h2', { id }, title),
      String(body).split('\n\n').filter(Boolean).map((t) => sfNode('p', {}, t)),
      items.length ? sfNode('ul', {}, items.map((i) => sfNode('li', {}, i))) : null,
      typed ? sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Type ', sfNode('b', {}, typed), ' to confirm'), typedInput) : null,
      sfNode('div', { class: 'sf-actions' }, no, ok));
    if (typed) {
      ok.disabled = true;
      typedInput.addEventListener('input', () => { ok.disabled = typedInput.value.trim() !== typed; });
    }
    const dlg = sfModal(form, id);
    form.addEventListener('submit', (ev) => { ev.preventDefault(); if (typed && typedInput.value.trim() !== typed) return; answer = true; dlg.close(); });
    no.addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => resolve(answer));
    (typedInput || (danger ? no : ok)).focus();
  });
}

/* "A question? What follows it." → { title, body }: for the places that kept a native confirm()'s question and its consequence in one string. */
function sfQuestion(sentence) {
  const m = /^(.*?\?)\s+(.*)$/s.exec(String(sentence));
  return m ? { title: m[1], body: m[2] } : { title: String(sentence), body: '' };
}

/* noticeDialog({ title, body, close }) → Promise<void>: a message that has to be read before the page goes on, which is what alert() was
   for. Anything that can wait is a notify() toast instead. */
function noticeDialog({ title, body = '', close = 'OK' }) {
  return new Promise((resolve) => {
    const id = `sf-dlg-${++sfSeq}`;
    const ok = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, close);
    const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, title),
      String(body).split('\n\n').filter(Boolean).map((t) => sfNode('p', {}, t)), sfNode('div', { class: 'sf-actions' }, ok));
    const dlg = sfModal(form, id);
    form.addEventListener('submit', (ev) => { ev.preventDefault(); dlg.close(); });
    dlg.addEventListener('close', () => resolve());
    ok.focus();
  });
}

/* formDialog({ title, body, fields, confirm, cancel, danger }) → Promise<{name: value}|null>. danger makes the button red. A field is { name, label, value, placeholder, hint,
   type, required, maxlength, inputmode, multiline, rows, validate(value) → a message to refuse it with, or '' }. multiline makes it a
   <textarea>, for a value of several lines (a PEM key, rclone config lines): an <input> drops the line breaks of what is pasted into it.
   type 'checkbox' gives true or false, and value: true ticks it. */
function formDialog({ title, body = '', fields = [], confirm = 'Save', cancel = 'Cancel', danger = false }) {
  return new Promise((resolve) => {
    const id = `sf-dlg-${++sfSeq}`;
    let answer = null;
    const inputs = fields.map((f) => f.multiline
      ? sfNode('textarea', { value: f.value ?? '', placeholder: f.placeholder, required: !!f.required, maxlength: f.maxlength, rows: f.rows || 4,
                             class: 'mono', autocomplete: 'off', spellcheck: false })
      : f.type === 'checkbox' ? sfNode('input', { type: 'checkbox', checked: f.value === true })
        : sfNode('input', { type: f.type || 'text', value: f.value ?? '', placeholder: f.placeholder, required: !!f.required,
                            maxlength: f.maxlength, inputmode: f.inputmode, autocomplete: 'off', spellcheck: false }));
    const err = sfNode('p', { class: 'sf-err', role: 'alert', hidden: true });
    const no = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, cancel);
    const form = sfNode('form', { method: 'dialog' },
      sfNode('h2', { id }, title),
      String(body).split('\n\n').filter(Boolean).map((t) => sfNode('p', { class: 'muted' }, t)),
      fields.map((f, i) => sfNode('label', { class: 'sf-field' }, sfNode('span', {}, f.label), inputs[i], f.hint ? sfNode('small', {}, f.hint) : null)),
      err,
      sfNode('div', { class: 'sf-actions' }, no, sfNode('button', { type: 'submit', class: `sf-btn ${danger ? 'danger' : 'pri'}` }, confirm)));
    const dlg = sfModal(form, id);
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const values = {};
      for (const [i, f] of fields.entries()) {
        if (f.type === 'checkbox') { values[f.name] = inputs[i].checked; continue; }
        const v = inputs[i].value.trim();
        const bad = f.validate ? f.validate(v) : '';
        if (bad) { err.textContent = bad; err.hidden = false; inputs[i].focus(); return; }
        values[f.name] = v;
      }
      answer = values;
      dlg.close();
    });
    no.addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => resolve(answer));
    if (inputs[0]) { inputs[0].focus(); inputs[0].select(); }
  });
}

/* ── Ctrl+K: one box for everything that can be reached by name ─── */
/* A native <dialog> with a text box and a list: type to filter by plain substring, Up and Down to move, Enter to run, Escape to close, and focus
   goes back to where it was. It lists the shortcuts in the registry above that can act right now, and whatever a page offers through
   sfPaletteSource(() => [{ label, hint, run }]): the main page offers its views and panels, chrome.js the other pages, each only when this
   account may use it. Every string is set as text. */
const SF_PALETTE_SOURCES = [];
function sfPaletteSource(fn) { SF_PALETTE_SOURCES.push(fn); }
function sfKeyLabel({ key, mods }) {
  const k = key.length === 1 ? key.toUpperCase() : key === ' ' ? 'Space' : key;
  return (mods === 'mod' ? 'Ctrl+' : mods === 'shift' ? 'Shift+' : '') + k;
}
function sfPaletteItems() {
  const items = [];
  for (const source of SF_PALETTE_SOURCES) { try { items.push(...source()); } catch { /* a source that fails offers nothing */ } }
  for (const sc of SF_SHORTCUTS) {
    if (sc.id === 'palette') continue;
    const ev = { key: sc.key, shiftKey: sc.mods === 'shift', ctrlKey: sc.mods === 'mod', metaKey: false, altKey: false, isComposing: false, target: document.body, preventDefault() {}, stopPropagation() {} };
    if (sc.when && !sc.when(ev)) continue;
    items.push({ label: sc.label, hint: `Shortcut ${sfKeyLabel(sc)}`, run: () => sc.run(ev) });
  }
  return items;
}
function sfPalette() {
  if (document.querySelector('dialog.sf-palette')) return;
  const items = sfPaletteItems();
  const id = `sf-pal-${++sfSeq}`;
  let shown = [], active = 0, chosen = null;
  const input = sfNode('input', { type: 'text', class: 'sf-pal-input', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': `${id}-list`, 'aria-autocomplete': 'list',
                                  'aria-label': 'Find a page, a panel or an action', placeholder: 'Find a page, a panel or an action', autocomplete: 'off', spellcheck: false });
  const list = sfNode('ul', { class: 'sf-pal-list', id: `${id}-list`, role: 'listbox', 'aria-label': 'Matches' });
  const status = sfNode('p', { class: 'sf-pal-status muted small', role: 'status' });
  const dlg = sfModal(sfNode('div', { class: 'sf-pal' }, sfNode('h2', { id, class: 'sf-sr' }, 'Command palette'), input, list, status), id);
  dlg.classList.add('sf-palette');
  const mark = () => {
    [...list.children].forEach((li, i) => li.setAttribute('aria-selected', String(i === active)));
    const li = list.children[active];
    if (li) { input.setAttribute('aria-activedescendant', li.id); li.scrollIntoView?.({ block: 'nearest' }); } else input.removeAttribute('aria-activedescendant');
  };
  const pick = (item) => { chosen = item; dlg.close(); };
  const draw = () => {
    const q = input.value.trim().toLowerCase();
    shown = items.filter((it) => !q || `${it.label} ${it.hint || ''}`.toLowerCase().includes(q));
    active = Math.min(active, Math.max(0, shown.length - 1));
    list.replaceChildren(...shown.map((it, i) => {
      const li = sfNode('li', { class: 'sf-pal-opt', role: 'option', id: `${id}-o${i}`, 'aria-selected': 'false' }, sfNode('span', { class: 'sf-pal-label' }, it.label), it.hint ? sfNode('span', { class: 'sf-pal-hint' }, it.hint) : null);
      li.addEventListener('mousedown', (ev) => ev.preventDefault());          // the text box keeps focus
      li.addEventListener('click', () => pick(it));
      return li;
    }));
    status.textContent = shown.length ? `${shown.length} ${shown.length === 1 ? 'match' : 'matches'}` : 'Nothing matches that.';
    mark();
  };
  input.addEventListener('input', () => { active = 0; draw(); });
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      ev.preventDefault();
      if (shown.length) { active = (active + (ev.key === 'ArrowDown' ? 1 : shown.length - 1)) % shown.length; mark(); }
    } else if (ev.key === 'Enter') {
      ev.preventDefault();
      if (shown[active]) pick(shown[active]);
    } else if (ev.key.toLowerCase() === 'k' && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); dlg.close(); }
  });
  dlg.addEventListener('close', () => { if (chosen) chosen.run(); });          // after sfModal has put focus back, so an action starts from where the person was
  draw();
  input.focus();
}
sfShortcut({ id: 'palette', key: 'k', mods: 'mod', label: 'Open the command palette', fields: true, run: (ev) => { ev.preventDefault(); sfPalette(); } });

/* The shortcut help is the registry, read back: what a shortcut is called, where it works and its key. */
function sfShortcutHelp() {
  const id = `sf-dlg-${++sfSeq}`;
  const done = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Close');
  const rows = sfShortcuts().map((s) => sfNode('div', { class: 'sf-keyrow' }, sfNode('dt', {}, sfNode('kbd', {}, sfKeyLabel(s))), sfNode('dd', {}, s.label, s.where && s.where !== 'Anywhere on the page' ? sfNode('small', {}, ` (${s.where})`) : null)));
  const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, 'Keyboard shortcuts'),
    sfNode('p', { class: 'muted small' }, 'A shortcut does nothing while you type in a field or while a dialog is open.'),
    sfNode('dl', { class: 'sf-keys-list' }, rows), sfNode('div', { class: 'sf-actions' }, done));
  sfModal(form, id);
  done.focus();
}
sfShortcut({ id: 'shortcut-help', key: '?', label: 'Show the keyboard shortcuts', run: (ev) => { ev.preventDefault(); sfShortcutHelp(); } });

/* ── feature switches (Admin → Features) ─────────────────────────── */
/* The server writes the features that are off into <html data-off="moves toolbox"> (features.py), so a page hides them from its first
   paint: components.css hides every element marked data-feature with one of those names, and code asks sfFeatureOn before it offers
   or fetches anything of one. Hiding is only the courtesy: the server refuses a feature that is off (409) whatever the page does. */
const sfOff = new Set(String(document.documentElement?.dataset?.off || '').split(/\s+/).filter(Boolean));
const sfFeatureOn = (name) => !name || !sfOff.has(name);

/* ── confirm it is you before commands run on hosts ────────────────── */
/* The password is typed only at the sign-in portal. Where the server wants the person again (a 403 with `reauth`), they give a fresh
   second factor, a code from their authenticator app or a touch of their security key, which the server hands to the sign-in service
   (POST /api/reauth); it stays confirmed for 5 minutes. The first confirmation also gives this browser its route key (routecode.py). */
let sfMePromise = null;
function sfMe() {                 // who is signed in and what they may do, asked once for the page
  if (!sfMePromise) sfMePromise = getJSON('/api/me').catch((err) => { sfMePromise = null; throw err; });
  return sfMePromise;
}
async function sfKnowUser() {     // so a password manager can offer the right step-up passphrase; asked only when one is wanted
  if (sfUserName) return;
  try { sfUserName = (await sfMe()).username || ''; } catch { /* the hint is optional */ }
}
const sfUnb64u = (t) => Uint8Array.from(atob(String(t).replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
async function sfTouchKey(options) {         // the sign-in service's challenge → the assertion it checks
  const pk = options.publicKey || options;
  const cred = await navigator.credentials.get({ publicKey: { ...pk, challenge: sfUnb64u(pk.challenge),
    allowCredentials: (pk.allowCredentials || []).map((c) => ({ ...c, id: sfUnb64u(c.id) })) } });
  const r = cred.response;
  return { id: cred.id, rawId: sfB64u(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
    response: { clientDataJSON: sfB64u(r.clientDataJSON), authenticatorData: sfB64u(r.authenticatorData), signature: sfB64u(r.signature),
      userHandle: r.userHandle ? sfB64u(r.userHandle) : undefined } };
}
function sfSecondFactor(ids, title, text, url, extra) {    // one dialog: a code, or a security key; resolves with the server's answer
  return new Promise((resolve, reject) => {
    const code = sfNode('input', { id: ids.code, type: 'text', inputmode: 'numeric', pattern: '[0-9]{6,8}', maxlength: '8', autocomplete: 'one-time-code', required: true });
    const msg = sfNode('p', { id: ids.msg, class: 'sf-err', role: 'alert', hidden: true });
    const cancel = sfNode('button', { id: ids.cancel, type: 'button', class: 'sf-btn ghost' }, 'Cancel');
    const key = sfNode('button', { id: ids.key, type: 'button', class: 'sf-btn' }, 'Use a security key');
    const form = sfNode('form', { id: ids.form, method: 'dialog' },
      sfNode('h2', { id: ids.title }, title), sfNode('p', { class: 'muted' }, text),
      sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Code from your authenticator app'), code), msg,
      sfNode('div', { class: 'sf-actions' }, cancel, navigator.credentials ? key : null, sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Confirm')));
    const dlg = sfModal(form, ids.title);
    let settled = false;
    const finish = (fn, arg) => { if (settled) return; settled = true; fn(arg); };
    const say = (t) => { msg.textContent = t; msg.hidden = !t; };
    const send = async (body) => {
      const res = await fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...body, ...extra }) });
      if (res.status === 401) { dlg.close(); finish(reject, new Error('Sign in required')); sfSignedOut(); return; }
      if (!res.ok) { say((await res.json().catch(() => ({}))).error || res.statusText); code.focus(); return; }
      finish(resolve, await res.json().catch(() => ({}))); dlg.close();
    };
    form.addEventListener('submit', (ev) => { ev.preventDefault(); const c = code.value.trim(); code.value = ''; send({ method: 'totp', code: c }); });
    key.addEventListener('click', async () => {
      try {
        const opt = await fetch('/api/reauth/webauthn', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        if (!opt.ok) { say((await opt.json().catch(() => ({}))).error || opt.statusText); return; }
        await send({ method: 'webauthn', credential: await sfTouchKey(await opt.json()) });
      } catch (err) { say(err.message); }
    });
    cancel.addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => finish(reject, new Error('Not confirmed: nothing was run')));
    code.focus();
  });
}
let sfReauth = null;
function confirmPassword() {      // one dialog however many calls are waiting on it (the name every page already calls)
  if (sfReauth) return sfReauth;
  sfReauth = sfSecondFactor({ code: 'reauthcode', msg: 'reauthmsg', cancel: 'reauthcancel', key: 'reauthkey', form: 'reauthform', title: 'reauthtitle' },
    'Confirm it is you', 'Running commands on your hosts needs a fresh code from your authenticator app, or your security key. It stays confirmed for 5 minutes.',
    '/api/reauth', { route_code: true })
    .then((got) => { if (got && got.route_key) sfRouteKeep({ key: got.route_key, skew: got.now - Date.now() / 1000 }); return got; })
    .finally(() => { sfReauth = null; });
  return sfReauth;
}

/* ── a step-up the key enclave checks itself (routes_enclave.py) ──── */
/* Making or rotating a key and releasing a sensitive secret answer 403 with `stepup` once someone has enrolled: the enclave wants this
   person's own proof, and the web app's word for it is not enough. Their step-up passphrase (the enclave's, not a sign-in password), or a
   security key's answer to a challenge the enclave made, goes to /api/enclave/stepup; it counts for five minutes. */
const sfB64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const sfUnB64u = (t) => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
let sfStepUp = null;
function confirmEnclave() {
  if (sfStepUp) return sfStepUp;
  sfStepUp = sfKnowUser().then(() => new Promise((resolve, reject) => {
    const pw = sfNode('input', { type: 'password', autocomplete: 'current-password', required: true });
    const msg = sfNode('p', { class: 'sf-err', role: 'alert', hidden: true });
    const cancel = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, 'Cancel');
    const key = sfNode('button', { type: 'button', class: 'sf-btn ghost', title: 'Touch a security key you enrolled: the key enclave checks its answer' }, 'Use a security key');
    key.hidden = !window.PublicKeyCredential;
    const form = sfNode('form', { method: 'dialog' },
      sfNode('h2', { id: 'stepuptitle' }, 'The key enclave asks who you are'),
      sfNode('p', { class: 'muted' }, 'Making or changing a key, and releasing a secret marked sensitive, need your step-up passphrase checked by the key enclave itself. It stays checked for 5 minutes.'),
      sfUserName ? sfNode('input', { type: 'text', autocomplete: 'username', value: sfUserName, hidden: true }) : null,
      sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Step-up passphrase'), pw), msg,
      sfNode('div', { class: 'sf-actions' }, cancel, key, sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Confirm')));
    const dlg = sfModal(form, 'stepuptitle');
    let settled = false;
    const finish = (fn, arg) => { if (settled) return; settled = true; fn(arg); };
    const send = async (body) => {
      const res = await sfCodedFetch('/api/enclave/stepup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      if (res.status === 401) { dlg.close(); finish(reject, new Error('Sign in required')); sfSignedOut(); return; }
      if (!res.ok) { msg.textContent = (await res.json().catch(() => ({}))).error || res.statusText; msg.hidden = false; pw.focus(); return; }
      finish(resolve); dlg.close();
    };
    form.addEventListener('submit', (ev) => { ev.preventDefault(); const password = pw.value; pw.value = ''; send({ password }); });
    key.addEventListener('click', async () => {
      try {
        const begin = await sfCodedFetch('/api/enclave/stepup/begin', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        const o = await begin.json();
        if (!begin.ok) throw new Error(o.error || begin.statusText);
        const got = await navigator.credentials.get({ publicKey: { ...o, challenge: sfUnB64u(o.challenge), allowCredentials: o.allowCredentials.map((c) => ({ ...c, id: sfUnB64u(c.id) })) } });
        await send({ fido: { id: sfB64u(got.rawId), clientDataJSON: sfB64u(got.response.clientDataJSON), authenticatorData: sfB64u(got.response.authenticatorData), signature: sfB64u(got.response.signature) } });
      } catch (err) { msg.textContent = err.message; msg.hidden = false; }
    });
    cancel.addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => finish(reject, new Error('Not confirmed with the key enclave: nothing was done')));
    pw.focus();
  })).finally(() => { sfStepUp = null; });
  return sfStepUp;
}

/* ── a person checks a host's SSH key before a password goes to it ── */
function confirmHostKey(hk) {
  return new Promise((resolve, reject) => {
    const msg = sfNode('p', { class: 'sf-err', role: 'alert', hidden: true });
    const cancel = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, 'Cancel');
    const host = hk.port && hk.port !== 22 ? `${hk.host} (port ${hk.port})` : hk.host;
    const form = sfNode('form', { method: 'dialog' },
      sfNode('h2', { id: 'hktitle' }, 'Check this host’s SSH key'),
      sfNode('p', { class: 'muted' }, 'A password is about to go to ', sfNode('b', {}, host), '. The controller has not talked to it before, or nobody has checked its key yet. Run this on that machine and compare:'),
      sfNode('pre', {}, 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'),
      sfNode('ul', { class: 'sf-keys' }, hk.keys.map((k) => sfNode('li', {}, sfNode('code', {}, k.fingerprint), k.type ? ` ${k.type}` : ''))),
      sfNode('p', { class: 'muted small' }, 'If the fingerprints differ, something else answered at that address: cancel, and nothing is sent.'),
      msg,
      sfNode('div', { class: 'sf-actions' }, cancel, sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'They match')));
    const dlg = sfModal(form, 'hktitle');
    let settled = false;
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('/api/hostkey/confirm', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                                            body: JSON.stringify({ host: hk.host, port: hk.port, fingerprint: hk.keys[0].fingerprint }) });
        settled = true; dlg.close(); resolve();
      } catch (err) { msg.textContent = err.message; msg.hidden = false; }
    });
    cancel.addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => { if (!settled) { settled = true; reject(new Error('Host key not confirmed: no password was sent')); } });
  });
}

/* ── the code of the moment on sensitive requests (routecode.py) ──── */
/* A request that changes keys, the enclave, deploys, consoles or host access carries a code that changes every 30 seconds, in its path:
   POST /api/keys goes out as POST /api/~1a2b3c4d/keys. The code is HMAC-SHA256 of the method, the route and the half minute under this
   session's route key, which the first confirmation gave this browser. SHA-256 is written out here because crypto.subtle is only there over https. */
const SF_SENSITIVE = /^\/api\/(keys|bindings|enclave|deploy|console|access|agents|security\/webauthn)(\/.*)?$/;
const sfPrimes = (n) => { const out = []; for (let c = 2; out.length < n; c++) if (out.every((p) => c % p)) out.push(c); return out; };
const SF_K = Uint32Array.from(sfPrimes(64), (p) => Math.floor((Math.cbrt(p) % 1) * 4294967296));
function sfSha256(msg) {            // Uint8Array → Uint8Array(32)
  const h = Uint32Array.from(sfPrimes(8), (p) => Math.floor((Math.sqrt(p) % 1) * 4294967296));
  const len = msg.length, total = ((len + 72) >> 6) << 6, m = new Uint8Array(total), v = new DataView(m.buffer), w = new Uint32Array(64);
  m.set(msg); m[len] = 0x80; v.setUint32(total - 8, Math.floor(len / 0x20000000)); v.setUint32(total - 4, (len << 3) >>> 0);
  const rot = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < total; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = v.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) w[i] = w[i - 16] + (rot(w[i - 15], 7) ^ rot(w[i - 15], 18) ^ (w[i - 15] >>> 3)) + w[i - 7] + (rot(w[i - 2], 17) ^ rot(w[i - 2], 19) ^ (w[i - 2] >>> 10));
    let [a, b, c, d, e, f, g, k] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (k + (rot(e, 6) ^ rot(e, 11) ^ rot(e, 25)) + ((e & f) ^ (~e & g)) + SF_K[i] + w[i]) >>> 0;
      const t2 = ((rot(a, 2) ^ rot(a, 13) ^ rot(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      k = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    [a, b, c, d, e, f, g, k].forEach((x, i) => { h[i] += x; });
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  h.forEach((x, i) => ov.setUint32(i * 4, x));
  return out;
}
function sfHmacHex(keyHex, text) {
  const key = new Uint8Array(64), msg = new TextEncoder().encode(text);
  key.set(Uint8Array.from(keyHex.match(/../g) || [], (b) => parseInt(b, 16)));
  const pad = (x) => { const p = new Uint8Array(64); for (let i = 0; i < 64; i++) p[i] = key[i] ^ x; return p; };
  const join = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
  return Array.from(sfSha256(join(pad(0x5c), sfSha256(join(pad(0x36), msg)))), (b) => b.toString(16).padStart(2, '0')).join('');
}
function sfRouteKey() { try { return JSON.parse(localStorage.getItem('sf.route') || 'null'); } catch { return null; } }
function sfRouteKeep(state) { try { localStorage.setItem('sf.route', JSON.stringify(state)); } catch { /* storage blocked: asked for again next time */ } }
function sfRoute(method, path) {    // the path as it is sent: with the code of the moment in it, where the route is a sensitive one
  const m = String(method || 'GET').toUpperCase(), bare = String(path).split('?')[0], st = sfRouteKey();
  if (!st || !st.key || m === 'GET' || m === 'HEAD' || !SF_SENSITIVE.test(bare)) return path;
  const half = Math.floor((Date.now() / 1000 + (st.skew || 0)) / 30);
  return `/api/~${sfHmacHex(st.key, `${m} ${bare}|${half}`).slice(0, 8)}${String(path).slice(4)}`;
}
let sfRouteAsk = null;
function sfRouteKeyAgain() {       // the route key again, behind a fresh second factor: one dialog however many calls are waiting on it
  if (sfRouteAsk) return sfRouteAsk;
  sfRouteAsk = sfSecondFactor({ code: 'routecodein', msg: 'routemsg', cancel: 'routecancel', key: 'routekey', form: 'routeform', title: 'routetitle' },
    'Confirm it is you', 'This browser has lost the key that signs sensitive requests for this session. A code from your authenticator app, or your security key, gives it back.',
    '/api/routecode', {})
    .finally(() => { sfRouteAsk = null; });
  return sfRouteAsk;
}
async function sfCodedFetch(path, init, again = false) {
  const res = await fetch(sfRoute(init.method, path), { credentials: 'same-origin', ...init });
  if (res.status !== 403 || again) return res;
  const body = await res.clone().json().catch(() => ({}));
  if (!body.routecode) return res;
  const st = sfRouteKey(), skew = body.now - Date.now() / 1000;
  if (st && st.key && Math.abs(skew - (st.skew || 0)) > 5) sfRouteKeep({ key: st.key, skew });          // this machine's clock is off: the server's counts
  else {                              // this browser has no key for the session, or not this one: it is given again, behind the password
    const got = await sfRouteKeyAgain();
    sfRouteKeep({ key: got.route_key, skew: got.now - Date.now() / 1000 });
  }
  return sfCodedFetch(path, init, true);
}

/* ── the one api() ───────────────────────────────────────────────── */
/* Returns the Response of a request that worked, and throws an Error (with .status and .body) for one that did not. It handles, in one
   place, what every page used to do for itself: a 401 empties the page and loads it again (the proxy sends it to the sign-in portal); a
   403 that asks the person to confirm it is them opens the second-factor dialog and retries once; a 409 that carries a host key shows it to the person and retries. `busy: element` shows the busy
   state on that element for as long as the call takes. */
function api(path, opts = {}) {
  const { busy: el, ...init } = opts;
  return el ? withBusy(el, () => sfFetch(path, init, false)) : sfFetch(path, init, false);
}
const sfNever = () => new Promise(() => {});
async function sfFetch(path, init, confirmed, busyTries = 0, steppedUp = false) {
  // Once the page is signed out its body is empty until the sign-in portal loads, and that navigation aborts what is still open: a request that
  // settles then never settles for its caller, whose handler would only draw on (or fail to find) what is no longer there.
  let res;
  try {
    res = await sfCodedFetch(path, init);
  } catch (err) {
    if (sfSignedOut.gone) return sfNever();
    throw err;
  }
  if (sfSignedOut.gone) return sfNever();
  if (res.status === 401) {          // the sign-in is gone: session.js empties the page and loads it again
    const msg = (await res.json().catch(() => ({}))).error || '';
    sfSignedOut(/ended/.test(msg) ? 'ended' : ''); return sfNever();
  }
  if (res.status === 403 && !confirmed && (await res.clone().json().catch(() => ({}))).reauth) {
    await confirmPassword();                     // commands on hosts: a fresh second factor, then retry once
    return sfFetch(path, init, true, busyTries, steppedUp);
  }
  if (res.status === 403 && !steppedUp && (await res.clone().json().catch(() => ({}))).stepup) {
    await confirmEnclave();                      // the key enclave checks this person itself, then retry once
    return sfFetch(path, init, confirmed, busyTries, true);
  }
  // the server is doing as much of this work as it takes at once (a folder analysis on a big index): a GET waits as long as it says, and asks again
  if (res.status === 503 && res.headers.get('Retry-After') && (init.method || 'GET').toUpperCase() === 'GET' && busyTries < 40) {   // about 90 s: an analysis made for the first time on a busy server takes that long
    await new Promise((ok) => setTimeout(ok, Math.min(30, Number(res.headers.get('Retry-After')) || 5) * 1000));
    return sfFetch(path, init, confirmed, busyTries + 1);
  }
  if (res.status === 409) {                      // a password would go to a host key nobody checked: show it first
    const hk = (await res.clone().json().catch(() => ({}))).hostkey;
    if (hk) { await confirmHostKey(hk); return sfFetch(path, init, confirmed); }
  }
  if (!res.ok) {
    let msg = res.statusText, body = null;
    try { body = await res.json(); msg = body.error || msg; } catch { /* not JSON */ }
    const err = new Error(msg);
    err.status = res.status;
    err.body = body;
    throw err;
  }
  return sfAfterSignOut(res);
}
/* The headers came before sign-out, but the body may come after: reading it then never settles either, so no handler draws on the emptied page. */
function sfAfterSignOut(res) {
  for (const how of ['json', 'text']) {
    const read = res[how].bind(res);
    res[how] = async () => {
      let got;
      try { got = await read(); } catch (err) { if (sfSignedOut.gone) return sfNever(); throw err; }
      return sfSignedOut.gone ? sfNever() : got;
    };
  }
  return res;
}
const getJSON = async (path, opts) => (await api(path, opts)).json();
/* A request as the page goes away (pagehide): keepalive lets it outlive the page, and nobody is left to read the answer or
   be asked for a password, so it is only for letting the server know, such as closing a console (consoleview.js). */
function sfOnLeave(path, method = 'POST') { fetch(sfRoute(method, path), { method, credentials: 'same-origin', keepalive: true }).catch(() => {}); }
const postJSON = (path, body, opts = {}) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), ...opts });

/* Who is signed in decides whose preferences apply: the account last seen here was applied at the top, this makes sure it was the right one. */
sfMe().then((me) => {
  if (!me || !me.username) return;
  try { localStorage.setItem('sf.prefs.who', me.username); } catch { /* storage blocked */ }
  sfPrefsApply(sfPrefsRead(me.username));
}).catch(() => { /* a 401 has already sent the page to the sign-in portal */ });

/* Back from the sign-in portal after a session ended: what the page held then, said once (sfLostWork wrote it). The break-glass page
   says it on its own sign-in page instead (login.js). */
sfMe().then((me) => {
  if (!me || !me.username || me.breakglass) return;
  let lost = null;
  try { lost = JSON.parse(localStorage.getItem('sf.lostwork') || 'null'); localStorage.removeItem('sf.lostwork'); } catch { return; }
  if (!lost || Date.now() - lost.at > 3600000) return;
  const parts = [lost.kept.length ? `Kept in this browser: ${lost.kept.join(', ')}.` : '', lost.lost.length ? `Could not be kept: ${lost.lost.join(', ')}.` : ''];
  if (parts.some(Boolean)) noticeDialog({ title: 'Your session ended', body: parts.filter(Boolean).join('\n\n') });
}).catch(() => {});
