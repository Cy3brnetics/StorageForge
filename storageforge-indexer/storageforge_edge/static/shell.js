// The shell: small helpers and the behaviour of the page's frame (sidebar tree, phone menu sheet, account menu, mode, theme,
// routes, drawers, toast). It names no product and no page: the page hands it its nav markup, its titles, what the signed-in
// role may do, and its loaders. No build step, nothing from another site. Every value goes into the page as text, never HTML.
//
// Three ways an element is hidden, never mixed:
// - permission: class "denied" (display:none!important), set by Shell.gate() from what the role may do; nothing else un-hides it;
// - mode: class "adv", hidden while #app has class "simple", unless a box around it (or the element) has class "showadv";
// - open or closed: the hidden attribute, for drawers, editors, pages and messages.
//
// The page also boots under node with a stand-in for the DOM (a test): no window, localStorage, matchMedia, pushState,
// createElementNS or document.addEventListener is used without asking first whether it is there.
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => (typeof root.querySelectorAll === 'function' ? [...root.querySelectorAll(sel)] : []);
const HAS_WINDOW = typeof window !== 'undefined';
const hasClass = (node, cls) => !!(node && node.classList && typeof node.classList.contains === 'function' && node.classList.contains(cls));

function el(tag, attrs = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const kid of kids) node.append(kid === null || kid === undefined ? '' : kid instanceof Node ? kid : String(kid));
  return node;
}

// A message line: its text, good or bad, hidden when there is nothing to say. Other classes on it are kept.
function say(node, text, good = false) {
  node.textContent = text;
  node.classList.toggle('msg', true);
  node.classList.toggle('good', !!good);
  node.classList.toggle('bad', !good);
  node.hidden = !text;
}

// ── a saved setting, per browser ────────────────────────────────────
const store = {
  get(key, fallback = null) {
    try { const v = typeof localStorage !== 'undefined' ? localStorage.getItem(key) : null; return v === null ? fallback : v; } catch (_) { return fallback; }
  },
  set(key, value) {
    try { if (typeof localStorage !== 'undefined') localStorage.setItem(key, value); } catch (_) { /* private mode: not kept */ }
  },
};

// ── icons: 24×24 outlines in the text colour, one table of path data ─
const ICONS = {
  overview: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
  changes: 'M9 3.5h6v3H9zM8.5 5H6a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V6a1 1 0 0 0-1-1h-2.5M9 14l2 2 4-4.5',
  globe: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM3.5 9h17M3.5 15h17M12 3c2.4 2.6 3.6 5.6 3.6 9s-1.2 6.4-3.6 9c-2.4-2.6-3.6-5.6-3.6-9S9.6 5.6 12 3z',
  at: 'M16 12a4 4 0 1 1-8 0a4 4 0 1 1 8 0zM16 12v1.5a2.5 2.5 0 0 0 5 0V12a9 9 0 1 0-3.6 7.2',
  code: 'M8 7l-5 5 5 5M16 7l5 5-5 5M13.5 4l-3 16',
  phone: 'M8 3h8a1.5 1.5 0 0 1 1.5 1.5v15A1.5 1.5 0 0 1 16 21H8a1.5 1.5 0 0 1-1.5-1.5v-15A1.5 1.5 0 0 1 8 3zM11 17.5h2',
  list: 'M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01',
  exit: 'M10 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h5M15 8l4 4-4 4M19 12H9',
  site: 'M4 21V5a1 1 0 0 1 1-1h9a1 1 0 0 1 1 1v16M15 10h4a1 1 0 0 1 1 1v10M3 21h18M8 8h3M8 12h3M8 16h3',
  plus: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 8v8M8 12h8',
  network: 'M12 3a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5zM5 16a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5zM19 16a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5zM10.8 7.7L6.3 16M13.2 7.7l4.5 8.3M7.5 18.5h9',
  relay: 'M4 8h14l-3.5-3.5M20 16H6l3.5 3.5',
  key: 'M7.5 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM11.5 12H21M18 12v3M21 12v2.5',
  activity: 'M3 12h4l3-8 4 16 3-8h4',
  map: 'M9 4L3 6.5v13.5l6-2.5 6 2.5 6-2.5V4l-6 2.5L9 4zM9 4v13.5M15 6.5V20',
  gear: 'M4 7h9M17 7h3M4 12h3M11 12h9M4 17h11M19 17h1M15 5v4M9 10v4M17 15v4',
  scroll: 'M7 3h7l5 5v12a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zM14 3v5h5M9 13h6M9 17h6',
  shield: 'M12 3l7.5 3v5.5c0 4.6-3.1 7.9-7.5 9.5-4.4-1.6-7.5-4.9-7.5-9.5V6L12 3zM9 12l2 2 4-4',
  menu: 'M4 7h16M4 12h16M4 17h16',
  close: 'M6 6l12 12M18 6L6 18',
  chevron: 'M9 6l6 6-6 6',
  back: 'M15 6l-6 6 6 6',
  search: 'M11 4a7 7 0 1 0 0 14a7 7 0 1 0 0-14zM20 20l-4-4',
  copy: 'M9 9h10a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-9a1 1 0 0 1-1-1V9zM5.5 15H5a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1h9a1 1 0 0 1 1 1v.5',
  download: 'M12 4v11M7 10l5 5 5-5M5 20h14',
  check: 'M5 12.5l4.5 4.5L19 7',
  alert: 'M12 4l9 16H3l9-16zM12 10v4M12 17h.01',
  info: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 11v5M12 8h.01',
  more: 'M6 12h.01M12 12h.01M18 12h.01',
  sun: 'M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM12 2.5v2M12 19.5v2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M2.5 12h2M19.5 12h2M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4',
  moon: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z',
  screen: 'M4 5h16a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1zM8 20h8M12 16v4',
  user: 'M12 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM4.5 20.5a7.5 7.5 0 0 1 15 0',
  signout: 'M14 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4M10 16l-4-4 4-4M6 12h10',
  layers: 'M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5',
};
const SVGNS = 'http://www.w3.org/2000/svg';

// An icon as an <svg>, or null where the document cannot make one (the node stand-in).
function icon(name, size = 20) {
  if (!ICONS[name] || typeof document.createElementNS !== 'function') return null;
  const svg = document.createElementNS(SVGNS, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor',
    'stroke-width': '1.75', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', focusable: 'false' })) svg.setAttribute(k, String(v));
  const path = document.createElementNS(SVGNS, 'path');
  path.setAttribute('d', ICONS[name]);
  svg.append(path);
  return svg;
}

// ── pills: a dot and a word, never colour alone ──────────────────────
// A raw value from the server → [the word shown, its colour]. A value not listed is shown as it is, in grey.
const PILLS = {
  up: ['Up', 'good'], down: ['Down', 'bad'], degraded: ['Degraded', 'warn'], drained: ['Drained', 'muted'], drain: ['Drained', 'muted'],
  planned: ['Waiting', 'info'], applied: ['Applied', 'good'], discarded: ['Discarded', 'muted'], stale: ['Stale', 'warn'], failed: ['Failed', 'bad'],
  open: ['Open', 'warn'], used: ['Used', 'muted'], expired: ['Expired', 'muted'], online: ['Online', 'good'], offline: ['Offline', 'bad'],
  active: ['Active', 'good'], standby: ['Standby', 'info'], retired: ['Retired', 'muted'], ok: ['OK', 'good'],
  crit: ['Critical', 'bad'], warn: ['Warning', 'warn'], note: ['Note', 'info'],
  pq: ['Post-quantum', 'good'], hybrid: ['Hybrid', 'good'], classical_no_pq: ['Classical, no option', 'warn'],
  classical_exception: ['Classical by exception', 'info'], needs_action: ['To do', 'bad'],
};
function pill(value, variant) {
  const known = PILLS[value];
  const word = known && variant === undefined ? known[0] : String(value);
  return el('span', { class: `pill ${variant || (known ? known[1] : 'muted')}` }, word);
}

// ── tables ──────────────────────────────────────────────────────────
// fill(table, rows, {empty, advCols}): one <tr> per row. Each cell gets its column's name (data-label, for phone cards) and the
// column's "adv" class. With no rows, one row says so, or shows an empty state: {title, text, icon, action: {label, onclick, need}}.
function fill(table, rows, opts = {}) {
  const tbody = $('tbody', table);
  const heads = $$('thead th', table);
  const labels = heads.map((th) => (th.textContent || '').trim());
  const adv = heads.map((th, i) => (opts.advCols || []).includes(i) || hasClass(th, 'adv'));
  tbody.replaceChildren(...rows.map((cells) => el('tr', {}, ...cells.map((c, i) => {
    const attrs = labels[i] ? { 'data-label': labels[i] } : {};
    if (adv[i]) attrs.class = 'adv';
    return el('td', attrs, c);
  }))));
  if (rows.length) return;
  const span = String(heads.length || ($('thead tr', table) || { children: [] }).children.length);
  const e = opts.empty;
  if (!e || typeof e === 'string') {
    tbody.append(el('tr', {}, el('td', { colspan: span, class: 'muted' }, e || 'Nothing here yet.')));
    return;
  }
  const box = el('div', { class: 'empty' });
  const pic = e.icon ? icon(e.icon, 24) : null;
  if (pic) box.append(el('span', { class: 'icon' }, pic));
  box.append(el('b', {}, e.title || 'Nothing here yet'));
  if (e.text) box.append(el('p', {}, e.text));
  if (e.action && (!e.action.allowed || e.action.allowed())) {
    box.append(el('button', { class: 'btn pri', type: 'button', onclick: e.action.onclick }, e.action.label));
  }
  tbody.append(el('tr', {}, el('td', { colspan: span }, box)));
}

// A count in a badge, hidden at zero; any number of badges show the same count.
function badge(count, ...sels) {
  for (const sel of sels) {
    const node = $(sel);
    if (!node) continue;
    node.hidden = !count;
    node.textContent = String(count || 0);
  }
}

// ── toast: a quiet "done" that goes away by itself ──────────────────
let toastTimer = null;
function toast(text, ms = 3200) {
  const node = $('#toast');
  if (!node) return;
  node.textContent = text;
  node.hidden = !text;
  if (toastTimer && typeof clearTimeout === 'function') clearTimeout(toastTimer);
  if (text && typeof setTimeout === 'function' && HAS_WINDOW) toastTimer = setTimeout(() => { node.hidden = true; }, ms);
}

// ── the Shell object: mode, theme, permissions, routes, sidebar tree, sheets, drawers, refresh ─
const Shell = {
  store,
  icon,

  // Icons named by data-icon="…" go in as each element's first child, once.
  enhance(root = document) {
    for (const node of $$('[data-icon]', root)) {
      if (node.dataset.iconDone) continue;
      const svg = icon(node.dataset.icon, hasClass(node, 'tab') ? 18 : 20);
      if (!svg) continue;
      node.prepend(svg);
      node.dataset.iconDone = '1';
    }
  },

  // ── mode: simple (the default) or advanced, per browser ──
  mode: {
    get() { return store.get('ui.mode') === 'advanced' ? 'advanced' : 'simple'; },
    chosen() { return store.get('ui.mode') !== null; },
    set(m) { store.set('ui.mode', m === 'advanced' ? 'advanced' : 'simple'); Shell.mode.apply(); },
    apply() {
      const m = Shell.mode.get();
      const app = $('#app');
      if (app) app.classList.toggle('simple', m === 'simple');
      for (const b of $$('[data-mode]')) b.setAttribute('aria-pressed', String(b.dataset.mode === m));
      return m;
    },
  },

  // ── theme: system, light or dark, per browser ──
  theme: {
    get() { const t = store.get('ui.theme'); return t === 'light' || t === 'dark' ? t : 'system'; },
    set(t) { store.set('ui.theme', t); Shell.theme.apply(); },
    apply() {
      const t = Shell.theme.get();
      const root = document.documentElement;
      if (root && typeof root.setAttribute === 'function') {
        if (t === 'system') root.removeAttribute('data-theme'); else root.setAttribute('data-theme', t);
      }
      for (const b of $$('[data-theme-choice]')) b.setAttribute('aria-pressed', String(b.dataset.themeChoice === t));
    },
  },

  // ── permission: every [data-need] the role may not use gets the class "denied". It never un-hides anything. ──
  gate(may, root = document) {
    for (const node of $$('[data-need]', root)) node.classList.toggle('denied', !may(node.dataset.need));
  },

  // ── routes: #tab=<name>&open=<id>&pane=<x>&mode=<m> ──
  route: {
    parse(hash) {
      const out = {};
      for (const part of String(hash || '').replace(/^#/, '').split('&')) {
        const at = part.indexOf('=');
        if (at < 1) continue;
        try { out[part.slice(0, at)] = decodeURIComponent(part.slice(at + 1)); } catch (_) { /* a broken escape: left out */ }
      }
      return out;
    },
    format(r) {
      return '#' + ['tab', 'open', 'pane'].filter((k) => r[k]).map((k) => `${k}=${encodeURIComponent(r[k])}`).join('&');
    },
    last: '',
    // Writes the route into the address bar: a new history entry when the person moved, else the same one replaced.
    set(r, push = false) {
      const hash = Shell.route.format(r);
      Shell.route.last = hash;
      if (typeof location !== 'undefined' && location.hash === hash) return;
      if (push && typeof history.pushState === 'function') history.pushState(null, '', hash);
      else history.replaceState(null, '', hash);
    },
    // Back, Forward, or a link that changes the hash: cb(route), once per change.
    listen(cb) {
      if (!HAS_WINDOW || typeof window.addEventListener !== 'function') return;
      const on = () => {
        if (location.hash === Shell.route.last) return;
        Shell.route.last = location.hash;
        cb(Shell.route.parse(location.hash));
      };
      window.addEventListener('popstate', on);
      window.addEventListener('hashchange', on);
    },
  },

  // ── the sidebar tree ──
  nav: {
    folded() { try { return new Set(JSON.parse(store.get('ui.navfold', '[]'))); } catch (_) { return new Set(); } },
    fold(group, folded) {
      group.classList.toggle('folded', folded);
      const head = $('.navhead', group);
      if (head) head.setAttribute('aria-expanded', String(!folded));
      const all = Shell.nav.folded();
      if (folded) all.add(group.dataset.group); else all.delete(group.dataset.group);
      store.set('ui.navfold', JSON.stringify([...all]));
    },
    // The page shown: its item marked (and shown, even when advanced-only), its group open.
    select(tab) {
      for (const b of $$('#tabs .tab')) {
        const on = b.dataset.tab === tab;
        b.classList.toggle('on', on);
        if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
        b.classList.toggle('showadv', on);
        if (on && b.closest) {
          const group = b.closest('.navgroup');
          if (group && hasClass(group, 'folded')) Shell.nav.fold(group, false);
        }
      }
    },
    visible() {
      return $$('#tabs .tab, #tabs .navhead').filter((b) => b.offsetParent !== null || b.getClientRects().length);
    },
    init(onPick) {
      const folded = Shell.nav.folded();
      for (const group of $$('#tabs .navgroup')) {
        const head = $('.navhead', group);
        group.classList.toggle('folded', folded.has(group.dataset.group));
        if (!head) continue;
        head.setAttribute('aria-expanded', String(!folded.has(group.dataset.group)));
        head.addEventListener('click', () => Shell.nav.fold(group, !hasClass(group, 'folded')));
      }
      for (const b of $$('#tabs .tab')) b.addEventListener('click', () => { Shell.sheet.close(false); onPick(b.dataset.tab); });
      const nav = $('#tabs');
      if (!nav || typeof nav.addEventListener !== 'function') return;
      nav.addEventListener('keydown', (ev) => {
        const t = ev.target;
        if (!(hasClass(t, 'tab') || hasClass(t, 'navhead'))) return;
        const items = Shell.nav.visible();
        const at = items.indexOf(t);
        const group = t.closest('.navgroup');
        if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
          const next = items[(at + (ev.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length];
          if (next) { next.focus(); ev.preventDefault(); }
        } else if (ev.key === 'Home' || ev.key === 'End') {
          const next = ev.key === 'Home' ? items[0] : items[items.length - 1];
          if (next) { next.focus(); ev.preventDefault(); }
        } else if (ev.key === 'ArrowLeft' && group) {
          if (!hasClass(group, 'folded') && hasClass(t, 'navhead')) Shell.nav.fold(group, true);
          $('.navhead', group).focus();
          ev.preventDefault();
        } else if (ev.key === 'ArrowRight' && group && hasClass(t, 'navhead')) {
          if (hasClass(group, 'folded')) Shell.nav.fold(group, false);
          ev.preventDefault();
        }
      });
    },
  },

  // ── the menu sheet on phones and tablets: the sidebar slides in from the left, over a backdrop ──
  sheet: {
    isOpen() { const app = $('#app'); return hasClass(app, 'navopen'); },
    open() {
      $('#app').classList.toggle('navopen', true);
      $('#navscrim').hidden = false;
      $('#menubtn').setAttribute('aria-expanded', 'true');
      const first = $('#tabs .tab[aria-current=page]') || $('#tabs .tab');
      if (first) first.focus();                 // the sheet is visible as soon as its class is set: no wait, so Esc cannot race it
    },
    close(refocus = true) {
      if (!Shell.sheet.isOpen()) return;
      $('#app').classList.toggle('navopen', false);
      $('#navscrim').hidden = true;
      $('#menubtn').setAttribute('aria-expanded', 'false');
      if (refocus) $('#menubtn').focus();
    },
    // While open, Tab and Shift+Tab stay inside it.
    trap(ev) {
      if (ev.key !== 'Tab' || !Shell.sheet.isOpen()) return;
      const items = $$('#tabs button, #tabs a, #tabs input').filter((b) => b.getClientRects().length && !b.disabled);
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (!$('#tabs').contains(document.activeElement)) { first.focus(); ev.preventDefault(); }
      else if (ev.shiftKey && document.activeElement === first) { last.focus(); ev.preventDefault(); }
      else if (!ev.shiftKey && document.activeElement === last) { first.focus(); ev.preventDefault(); }
    },
  },

  // ── a menu that opens from a button (the account menu) ──
  menu(button, menu) {
    const close = () => { menu.hidden = true; button.setAttribute('aria-expanded', 'false'); };
    button.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const open = menu.hidden;
      menu.hidden = !open;
      button.setAttribute('aria-expanded', String(open));
      if (open) { const f = $('button, a', menu); if (f) f.focus(); }
    });
    if (typeof document.addEventListener === 'function') {
      document.addEventListener('click', (ev) => { if (!menu.hidden && !menu.contains(ev.target)) close(); });
      document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && !menu.hidden) { close(); button.focus(); } });
    }
    return close;
  },

  // ── drawers: an editor that docks to the right (pushing the page aside on a wide screen), one at a time ──
  drawer: {
    current: null,
    onRoute: null,           // set by the page: called with the open drawer's id (or '') so it can write the route
    open(node, how = {}) {
      if (Shell.drawer.current && Shell.drawer.current !== node) Shell.drawer.close(Shell.drawer.current, { quiet: true });
      Shell.drawer.current = node;
      node.hidden = false;
      $('#app').classList.toggle('dock', true);
      if (how.focus !== false) {
        const f = $('input:not([type=hidden]):not([disabled]), select, textarea, button', node);
        if (f) f.focus();
      }
      if (Shell.drawer.onRoute && how.route !== false) Shell.drawer.onRoute(how.id || node.id, true);
    },
    close(node = Shell.drawer.current, how = {}) {
      if (!node) return;
      node.hidden = true;
      if (Shell.drawer.current === node) Shell.drawer.current = null;
      $('#app').classList.toggle('dock', false);
      if (!how.quiet && Shell.drawer.onRoute) Shell.drawer.onRoute('', false);
    },
  },

  // ── input, and the sign-out after a spell without any ──
  // Every request through the sign-in check counts as use there, a poll too, so an open page would never be signed out for
  // inactivity. So: polls stop after POLL_PAUSE (or the sign-out time, if shorter) without input, and after start(minutes) the
  // page warns WARN before the end and then calls hooks.out(). Input in another tab of the page counts (the session is shared),
  // through localStorage, and so does a sign-out there. It goes by the clock, not by counting ticks, so a laptop that slept
  // through the time is signed out the moment it wakes.
  idle: {
    KEY: 'shell.lastInput', OUT: 'shell.signedOut', POLL_PAUSE: 5 * 60000, WARN: 60000, EVENTS: ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'scroll'],
    now: () => Date.now(),
    last: Date.now(), wrote: 0, ms: 0, started: 0, warning: false, timer: null, hooks: {}, listening: false,
    lastInput() {
      const other = Number(store.get(Shell.idle.KEY, 0)) || 0;
      return Math.max(Shell.idle.last, other <= Shell.idle.now() ? other : 0);       // a time ahead of the clock is not believed
    },
    quiet() { return Shell.idle.now() - Shell.idle.lastInput(); },
    mark() {
      const t = Shell.idle.now();
      Shell.idle.last = t;
      if (t - Shell.idle.wrote >= 5000) { Shell.idle.wrote = t; store.set(Shell.idle.KEY, String(t)); }
      if (Shell.idle.warning) Shell.idle.check();
    },
    pollPaused() { return Shell.idle.quiet() >= Math.min(Shell.idle.POLL_PAUSE, Shell.idle.ms || Infinity); },
    listen() {
      if (Shell.idle.listening || typeof document.addEventListener !== 'function') return;
      Shell.idle.listening = true;
      for (const type of Shell.idle.EVENTS) document.addEventListener(type, () => Shell.idle.mark(), { capture: true, passive: true });
      document.addEventListener('visibilitychange', () => Shell.idle.check());
    },
    start(minutes, hooks = {}) {
      Shell.idle.stop();
      Shell.idle.ms = Math.max(1, Number(minutes) || 0) * 60000;
      Shell.idle.hooks = hooks;
      Shell.idle.started = Shell.idle.now();
      Shell.idle.mark();
      Shell.idle.listen();
      if (typeof setInterval === 'function' && HAS_WINDOW) Shell.idle.timer = setInterval(() => Shell.idle.check(), 1000);
    },
    stop() {
      if (Shell.idle.timer !== null && typeof clearInterval === 'function') clearInterval(Shell.idle.timer);
      Shell.idle.timer = null;
      Shell.idle.ms = 0;
      if (Shell.idle.warning && Shell.idle.hooks.clear) Shell.idle.hooks.clear();
      Shell.idle.warning = false;
    },
    // What the clock says now: nothing, the warning with the seconds left, its end, or the sign-out ('idle', or 'elsewhere' when
    // another tab signed out after this one started).
    check() {
      const { ms, hooks } = Shell.idle;
      if (!ms) return 'off';
      if ((Number(store.get(Shell.idle.OUT, 0)) || 0) > Shell.idle.started) { Shell.idle.stop(); if (hooks.out) hooks.out('elsewhere'); return 'out'; }
      const q = Shell.idle.quiet();
      if (q >= ms) { Shell.idle.stop(); if (hooks.out) hooks.out('idle'); return 'out'; }
      if (q >= ms - Shell.idle.WARN) {
        Shell.idle.warning = true;
        if (hooks.warn) hooks.warn(Math.max(1, Math.ceil((ms - q) / 1000)));
        return 'warn';
      }
      if (Shell.idle.warning) { Shell.idle.warning = false; if (hooks.clear) hooks.clear(); }
      return 'ok';
    },
    // Tell the other tabs of the page that this one signed out.
    signedOut() { store.set(Shell.idle.OUT, String(Shell.idle.now())); },
  },

  // ── fn() every ms milliseconds while the page is in view and in use; not at all under node, so its process can end ──
  refreshEvery(fn, ms) {
    if (typeof setInterval !== 'function' || !HAS_WINDOW) return null;
    return setInterval(() => {
      if (typeof document.visibilityState === 'string' && document.visibilityState !== 'visible') return;
      if (Shell.idle.pollPaused()) return;          // a poll counts as use at the sign-in service: none while nobody is there
      Promise.resolve().then(fn).catch(() => { /* the next round tries again */ });
    }, ms);
  },

  // The header's title: the page, or a trail such as Domains › example.org.
  title(...parts) {
    const h = $('#pagetitle');
    if (!h) return;
    parts = parts.filter(Boolean);
    if (parts.length < 2 || typeof h.replaceChildren !== 'function') { h.textContent = parts.join(' › '); return; }
    h.replaceChildren(...parts.slice(0, -1).flatMap((p) => [el('span', { class: 'crumb' }, p), el('span', { class: 'crumb sep', 'aria-hidden': 'true' }, ' › ')]),
      parts[parts.length - 1]);
  },

  // The frame's own buttons: menu, backdrop, Esc, mode and theme switches.
  init(hooks = {}) {
    Shell.theme.apply();
    Shell.mode.apply();
    Shell.enhance();
    const on = (sel, type, fn) => { const n = $(sel); if (n && typeof n.addEventListener === 'function') n.addEventListener(type, fn); };
    on('#menubtn', 'click', () => (Shell.sheet.isOpen() ? Shell.sheet.close() : Shell.sheet.open()));
    on('#navscrim', 'click', () => Shell.sheet.close());
    on('#navclose', 'click', () => Shell.sheet.close());
    for (const b of $$('[data-mode]')) b.addEventListener('click', () => { Shell.mode.set(b.dataset.mode); if (hooks.mode) hooks.mode(b.dataset.mode); });
    for (const b of $$('[data-theme-choice]')) b.addEventListener('click', () => Shell.theme.set(b.dataset.themeChoice));
    if (typeof document.addEventListener === 'function') {
      document.addEventListener('keydown', (ev) => {
        Shell.sheet.trap(ev);
        if (ev.key !== 'Escape') return;
        if (Shell.sheet.isOpen()) { Shell.sheet.close(); return; }
        if (Shell.drawer.current) Shell.drawer.close();
      });
    }
  },
};
