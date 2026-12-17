'use strict';
/* Navigation, account controls, status updates and the command palette shared by the signed-in workspaces. */
const SF_CHIP = { secure: t('chip.security.secure'), warning: t('chip.security.warning'), critical: t('chip.security.critical'), unknown: t('chip.security.unknown') };
const sfSecDraws = [];
const sfNotifDraws = [];
let sfLastScanMark = null;
let sfLastNotifMark = null;
let sfFastPollUntil = 0;
let sfWatchTimer = 0;

function sfNoteScanMark(mark) {
  if (mark) sfLastScanMark = mark;
}

function sfNoteNotifMark(mark) {
  if (mark) sfLastNotifMark = mark;
}

function sfScanQueued() {
  sfFastPollUntil = Date.now() + 90000;
  sfScheduleWatch(2000);
}

/* Fills `chip` (a button) with where the security posture stands, always as "Security: …" with the reason under it, and keeps it fresh.
   `open()` is what a click does. `allowed()` says whether this person may see security at all: they see no chip if not.
   Returns the function that draws it again. */
function sfSecurityChip(chip, open, allowed = () => true, delay = 0) {
  const draw = async () => {
    if (!allowed()) { chip.hidden = true; return; }
    try {
      const p = await getJSON('/api/security/posture');
      chip.hidden = false;
      chip.className = `threat sec-${p.state}`;
      chip.replaceChildren(sfNode('b', {}, SF_CHIP[p.state] || SF_CHIP.unknown), sfNode('span', { class: 'threat-detail' }, p.banner));
      chip.title = p.banner;                 // the detail is cut to two lines on the chip; hovering still gives all of it
    } catch { chip.hidden = true; }
  };
  chip.addEventListener('click', open);
  sfSecDraws.push(draw);
  setInterval(() => { if (!document.hidden) draw(); }, 60000);
  setTimeout(draw, delay);
  return draw;
}

/* The count of open notifications, on every page (roadmap section 12): critical ones first and in words, so the number never stands alone.
   A click opens the center. Nothing is shown to someone who may not see alerts, or when nothing is open. */
function sfNotificationChip(chip, open, allowed = () => true, delay = 0) {
  let prevMark = null;
  const draw = async () => {
    if (!allowed()) { chip.hidden = true; return; }
    try {
      const { counts, total, mark } = await getJSON('/api/notifications/summary');
      chip.hidden = !total;
      const level = counts.crit ? 'crit' : counts.warn ? 'warn' : 'info';
      chip.className = `threat nt-${level}`;
      const head = counts.crit ? tn('chip.notify.critical', counts.crit) : tn('chip.notify.total', total);
      const rest = [counts.crit && counts.warn ? tn('chip.notify.warnings', counts.warn) : '', counts.crit && counts.info ? t('chip.notify.info.count', { n: counts.info }) : '',
                    !counts.crit && counts.warn ? tn('chip.notify.warnings.nonecrit', counts.warn) : '', !counts.crit && !counts.warn ? t('chip.notify.info') : ''].filter(Boolean).join(t('list.sep'));
      chip.replaceChildren(sfNode('b', {}, head), sfNode('span', { class: 'threat-detail' }, rest));
      chip.title = t('chip.notify.title', { what: rest ? t('chip.notify.headrest', { head, rest }) : head });
      const cnt = document.getElementById('ncrit'); if (cnt) cnt.textContent = counts.crit ? String(counts.crit) : '';
      if (mark) {
        const changed = prevMark !== null && prevMark !== mark;
        prevMark = mark;
        if (changed) document.dispatchEvent(new CustomEvent('sf:notifications', { detail: { counts, total, mark } }));
      }
    } catch { chip.hidden = true; }
  };
  chip.addEventListener('click', open);
  sfNotifDraws.push(draw);
  setInterval(() => { if (!document.hidden) draw(); }, 60000);
  setTimeout(draw, delay);
  return draw;
}

async function sfWatchTick() {
  sfWatchTimer = 0;
  const nextDelay = Date.now() < sfFastPollUntil ? 2000 : 8000;
  if (!document.hidden && sfPerms && sfPerms.has('hosts.view')) {
    try {
      const d = await getJSON('/api/hosts');
      const sm = d.scan_mark || null, nm = d.notif_mark || null;
      const scanChanged = sm && sfLastScanMark !== null && sm !== sfLastScanMark;
      const notifChanged = nm && sfLastNotifMark !== null && nm !== sfLastNotifMark;
      if (sm) sfLastScanMark = sm;
      if (nm) sfLastNotifMark = nm;
      if (scanChanged) {
        sfSecDraws.forEach((fn) => fn());
        sfNotifDraws.forEach((fn) => fn());
        document.dispatchEvent(new CustomEvent('sf:scan', { detail: d }));
      } else if (notifChanged) {
        sfNotifDraws.forEach((fn) => fn());
      }
    } catch { /* transient network error: try on the next tick */ }
  }
  sfScheduleWatch(nextDelay);
}

function sfScheduleWatch(ms) {
  clearTimeout(sfWatchTimer);
  sfWatchTimer = setTimeout(sfWatchTick, ms);
}

sfScheduleWatch(5000);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) sfScheduleWatch(200);
});

// [key, href, label, the permission it needs, the feature it belongs to (Admin → Features), if it can be turned off]
const SF_PAGES = [
  ['main', '/', t('page.main'), 'hosts.view'],
  ['datacenter', '/datacenter', t('page.datacenter'), 'hosts.view'],
  ['planner', '/planner', t('page.planner'), 'hosts.view', 'planner'],
  ['manage', '/manage', t('page.manage'), 'devices.view', 'network'],
  ['security', '/security', t('page.security'), 'security.view'],
  ['workloads', '/workloads', t('page.workloads'), 'workloads.view', 'workloads'],
  ['logs', '/logs', t('page.logs'), 'hostlogs.view', 'hostlogs'],
  ['admin', '/admin', t('page.admin'), 'hosts.view'],
];
const SF_PAGE_ICONS = {
  main: '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8.2 7.2 10.8 15.8M15.8 7.2 13.2 15.8M8.5 6h7"/>',
  datacenter: '<rect x="4" y="3" width="16" height="6" rx="1.5"/><rect x="4" y="15" width="16" height="6" rx="1.5"/><path d="M8 6h.01M8 18h.01M12 9v6"/>',
  planner: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M9 10v10"/>',
  manage: '<rect x="3" y="4" width="7" height="6" rx="1.5"/><rect x="14" y="14" width="7" height="6" rx="1.5"/><path d="M10 7h5a2 2 0 0 1 2 2v5"/>',
  security: '<path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"/>',
  workloads: '<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3zM12 12l8-4.5M12 12v9M12 12L4 7.5"/>',
  logs: '<path d="M4 6h16M4 12h16M4 18h10"/>',
  admin: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c0 .67.4 1.28 1.02 1.53.16.06.33.1.49.1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  changes: '<path d="M10 6h10M10 12h10M10 18h10M4 6l1 1 2-2M4 12l1 1 2-2M4 18l1 1 2-2"/>',
  moves: '<path d="M4 8h14l-3-3M20 16H6l3 3"/>',
  schedule: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="m20 20-4.5-4.5"/>',
};
function sfPageIcon(key) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  s.setAttribute('aria-hidden', 'true');
  s.innerHTML = SF_PAGE_ICONS[key] || '<circle cx="12" cy="12" r="4"/>';
  return s;
}

// the steps of a plan live in the main page's rail: one way in from here, under one name each
const SF_PLAN = [['changes', '/#/topo/changes', t('page.changes'), 'plans.view'], ['moves', '/#/topo/moves', t('page.moves'), 'plans.view', 'moves'], ['schedule', '/#/topo/schedule', t('page.schedule'), ['plans.view', 'deploy.view'], 'schedule']];
const SF_SEARCH_PAGE = ['search', '/search', t('page.search'), 'search.files'];
const sfHasNeed = (perms, need) => (Array.isArray(need) ? need.every((p) => perms.has(p)) : perms.has(need));
const SF_KEY_FEATURE = Object.fromEntries([...SF_PAGES, ...SF_PLAN].map(([key, , , , feature]) => [key, feature]));
const sfLinkOn = ([key]) => sfFeatureOn(SF_KEY_FEATURE[key]);       // a link to a feature turned off is not offered

/* Links to Host Logs (/logs), shared across Topology, Details, Notifications and /manage. */
function hlUrlTime(secs) {
  if (secs == null) return '';
  const iso = new Date(secs * 1000).toISOString();
  return `${iso.slice(0, 16)}Z`;
}
function hlLink(host, { q = '', unit = '', from = null } = {}) {
  return `/logs${sfFormatHash([], { lhost: host, unit, q, ...(from != null ? { range: 'custom', from: hlUrlTime(from) } : {}) })}`;
}
function hlLinkEl(host, label = t('logs.link'), opts = {}) {
  const title = opts.q ? t('logs.link.title.q', { host, q: opts.q }) : opts.unit ? t('logs.link.title.unit', { host, unit: opts.unit }) : t('logs.link.title', { host });
  return sfNode('a', { class: opts.small ? 'btn ghost sm' : 'btn', href: hlLink(host, opts), title, 'data-feature': 'hostlogs' }, label);
}
function hlDeviceWord(kind, name) {
  const v = String(name || '').trim();
  if (!v) return '';
  if (kind === 'mount' && !v.startsWith('/dev/')) return v;
  return v.replace(/^\/dev\/(mapper\/)?/, '').slice(0, 200);
}
function hlDeviceLinkEl(host, kind, name) {
  if (!host || typeof can !== 'function' || !can('hostlogs.view') || !sfFeatureOn('hostlogs')) return null;
  const q = hlDeviceWord(kind, name);
  return q ? hlLinkEl(host, t('logs.link'), { q, small: true }) : null;
}

/* What this session's connection used for its key exchange, from /api/me's tls (pqtls.py): post-quantum, classical, or not known when
   the request did not come through the proxy. Words always, the colour only follows them. */
const SF_TLS = {
  'post-quantum': ['tls-pq', t('tls.pq')],
  classical: ['tls-classical', t('tls.classical')],
  unknown: ['tls-unknown', t('tls.unknown')],
};
function sfTlsBadgeInfo(tls) {
  const k = tls && typeof tls === 'object' ? tls : {};
  const [cls, label] = SF_TLS[k.kind] || SF_TLS.unknown;
  const why = k.kind === 'classical' ? t('tls.classical.why') : k.kind === 'post-quantum' ? t('tls.pq.why') : t('tls.unknown.why');
  return { cls, label, title: t('tls.title', { text: typeof k.text === 'string' && k.text ? k.text : label, why }) };
}
function sfTlsBadge(tls) {
  const info = sfTlsBadgeInfo(tls);
  return sfNode('span', { id: 'sf-tls', class: `sf-tls ${info.cls}`, title: info.title, role: 'status' }, info.label);
}

/* The language switcher: a labelled <select> of the bundled catalogs, each named in its own language. A change reloads the page in it. */
function sfLangSwitcher() {
  const codes = sfLangAvailable();
  const select = sfNode('select', { id: 'sf-lang', 'aria-label': t('chrome.lang') },
    codes.map((code) => sfNode('option', { value: code, lang: code, selected: code === sfLang }, sfLangName(code))));
  select.addEventListener('change', () => sfSetLang(select.value));
  return sfNode('label', { class: 'sf-lang field', title: t('chrome.lang.tip') }, sfNode('span', {}, t('chrome.lang')), select);
}

/* The brand slot: the operator's logo and name, or nothing at all (null) when neither is set. */
function sfBrandSlot() {
  const name = sfBrandName();
  const logo = document.querySelector('meta[name="sf-brand-logo"]')?.content || '';
  if (!name && !logo) return null;
  return sfNode('div', { class: 'sf-brand brand' }, logo ? sfNode('img', { class: 'sf-brand-logo', src: logo, alt: '' }) : null,
    name ? sfNode('b', { title: name }, name) : null);
}

// On small screens the same controls move into a modal sheet. The browser handles
// focus containment and Escape. Restore the sidebar before following an in-page link.
function sfNavigationSheet(sidebar, toggle) {
  const small = matchMedia('(max-width: 1000px)');
  const sheet = sfNode('dialog', {class: 'sf-sheet', 'aria-label': t('chrome.menu')});
  const marker = document.createComment('sidebar');
  sidebar.before(marker);
  const close = () => {
    if (!sheet.open) return;
    sheet.close();
    marker.after(sidebar);
    sheet.remove();
    toggle.textContent = t('chrome.menu');
    toggle.setAttribute('aria-expanded', 'false');
    if (small.matches) toggle.focus({preventScroll: true});
  };
  toggle.addEventListener('click', () => {
    if (sheet.open) { close(); return; }
    toggle.textContent = t('setup.close');
    toggle.setAttribute('aria-expanded', 'true');
    document.body.append(sheet);
    sheet.append(sidebar);
    sheet.showModal();
    toggle.focus();
  });
  small.addEventListener('change', close);
  sheet.addEventListener('cancel', ev => { ev.preventDefault(); close(); });
  sheet.addEventListener('click', ev => {
    if (ev.target.closest('[data-tab]')) requestAnimationFrame(() => document.getElementById('panel')?.scrollIntoView({block:'nearest'}));
    if (ev.target === sheet || ev.target.closest('a, [data-tab], [data-sec], [data-view], [data-sub], [data-wb], [data-v], #mg-tree button, .sf-status button, #prefs, #sf-find')) close();
  }, {capture:true});
  sheet.addEventListener('submit', ev => { if (ev.target.id === 'sform') close(); });
}

// Branches fold independently of permissions. A deep link reopens the branch
// containing its destination. Each account keeps its own layout.
function sfNavigationTree(sidebar, user) {
  const key = 'sf.tree.' + user + '.' + sidebar.dataset.here;
  const stored = sfRecall(key, [], user);
  const folded = new Set(Array.isArray(stored) ? stored : []);
  const current = '[aria-current="page"], [aria-selected="true"], [aria-pressed="true"], .on';
  const groups = new WeakMap();
  function branch(head, items, id) {
    if (!items.length) return;
    const set = (closed) => {
      head.setAttribute('aria-expanded', String(!closed));
      items.forEach(item => item.classList.toggle('sf-folded', closed));
      if (closed !== folded.has(id)) {
        if (closed) folded.add(id); else folded.delete(id);
        sfStash(key, [...folded], user);
      }
      head.dispatchEvent(new CustomEvent('sf:branch', {bubbles:true}));
    };
    head.classList.add('sf-branch');
    head.removeAttribute('aria-hidden');
    head.setAttribute('role', 'button');
    head.tabIndex = 0;
    head.addEventListener('click', () => set(!folded.has(id)));
    head.addEventListener('keydown', ev => {
      if (!['Enter', ' ', 'ArrowRight', 'ArrowLeft'].includes(ev.key)) return;
      ev.preventDefault();
      if (ev.key === 'ArrowRight' && !folded.has(id)) {
        items.find(item => item.getClientRects().length && !item.disabled)?.focus();
        return;
      }
      set(ev.key === 'ArrowLeft' || (ev.key !== 'ArrowRight' && !folded.has(id)));
    });
    const update = () => { head.hidden = items.every(item => item.hidden); };
    update();
    set(folded.has(id) && !items.some(item => item.matches(current)));
    for (const item of items) groups.set(item, {set, update});
  }
  function register() {
    for (const head of sidebar.querySelectorAll('.sf-group, .rgroup, .sec-navlabel, .wb-nav-grp > .mg-tree-lbl')) {
      if (head.classList.contains('sf-branch')) continue;
      const items = [];
      for (let el = head.nextElementSibling; el && el.matches('button, a'); el = el.nextElementSibling) items.push(el);
      branch(head, items, head.dataset.group || head.dataset.i18n || head.textContent);
    }
  }
  register();
  // Network and Security rebuild their navigation when permissions arrive.
  const navChanges = new MutationObserver(register);
  for (const nav of sidebar.querySelectorAll('#wbnav, #sec-subnav')) {
    navChanges.observe(nav, {childList:true});
  }
  const observer = new MutationObserver(records => {
    for (const {target, attributeName} of records) {
      const group = groups.get(target);
      if (!group) continue;
      if (attributeName === 'hidden') group.update();
      if (target.classList.contains('sf-folded') && target.matches(current)) group.set(false);
    }
  });
  observer.observe(sidebar.querySelector('.sf-context'), {subtree:true, attributes:true,
    attributeFilter:['aria-selected', 'aria-pressed', 'aria-current', 'hidden']});
}

/* A single sidebar for all workspaces. Each page supplies its own middle section in the HTML. */
async function sfMountSidebar(sidebar) {
  const here = sidebar.dataset.here;
  const main = here === 'main';
  const pages = sfNode('nav', { id: 'sf-pages', 'aria-label': t('chrome.pages') });
  const toggle = sfNode('button', { id: 'hmore', type: 'button', class: 'sf-btn ghost sf-menu-toggle',
    'aria-expanded': 'false', 'aria-controls': 'sf-pages sf-account' }, t('chrome.menu'));
  sfNavigationSheet(sidebar, toggle);
  const context = sidebar.querySelector('.sf-context');
  context.id = 'sf-context';
  toggle.setAttribute('aria-controls', 'sf-pages sf-context sf-account');
  const title = [...SF_PAGES, SF_SEARCH_PAGE].find(([key]) => key === here)?.[2];
  const find = sfNode('button', {class:'sf-btn ghost', type:'button', id:'sf-find', onclick:sfPalette},
    sfPageIcon('search'), t('main.commands'), sfNode('kbd', {}, 'Ctrl K'));
  const heading = sfNode('div', {class:'sf-section-head'}, sfNode('strong', {}, title), find);
  sidebar.insertBefore(heading, context);
  // White label: the operator's name and logo when an admin set them (branding.py writes them into the page), and no brand slot at all
  // when not, so the site chip, the page links and the page's own title take its place. The head row keeps the small-screen menu button.
  const head = sfNode('div', { class: 'sf-head' }, sfBrandSlot(), sfNode('strong', {class:'sf-mobile-title'}, title), toggle);
  const markBare = () => head.classList.toggle('bare', !head.querySelector('.sf-brand, .sf-site'));
  markBare();
  sidebar.prepend(sfNode('div', { class: 'sf-global sf-chrome' }, head, pages));
  const chip = sfNode('button', { id: 'threatbanner', type: 'button', class: 'threat sec-unknown', hidden: true });
  const bell = sfNode('button', { id: 'notifchip', type: 'button', class: 'threat nt-none', hidden: true });
  const lock = sfNode('button', { id: 'lock', type: 'button', class: 'sf-btn ghost', onclick: sfSignOut }, t('chrome.signout'));
  // the code the sign-in portal asks for while a person adds a factor (routes_setup.py, /account/code): found from here, not only from a link
  const account = sfNode('div', { class: 'sf-user' },
    sfNode('button', { id: 'prefs', type: 'button', class: 'sf-btn ghost', onclick: sfPreferences }, t('chrome.prefs')),
    sfNode('a', { id: 'mycode', class: 'sf-btn ghost', href: '/account/code', target: '_blank', rel: 'noopener' }, t('chrome.mycode')),
    lock);
  sidebar.append(sfNode('div', { id: 'sf-account', class: 'sf-account sf-chrome' }, sfNode('div', { class: 'sf-status' }, chip, bell), sfLangSwitcher(), account));

  const renderLinks = (links) => {
    const hostVal = main ? document.getElementById('host')?.value : '';
    const resolved = links.map(([key, href, label]) => {
      const target = main && key === 'planner' && hostVal ? `${href}#overview@${encodeURIComponent(hostVal)}` : href;
      return [key, target, label];
    });
    const sig = JSON.stringify(resolved);
    if (pages._sig === sig) return;
    pages._sig = sig;
    pages.replaceChildren(...resolved.map(([key, href, label]) => sfNode('a', {
      id: main ? 'to' + key : null, class: 'sf-btn ghost', href, 'aria-current': key === here ? 'page' : null, title: label,
    }, sfPageIcon(key), sfNode('span', {}, label))));
  };
  const setSite = (site) => {
    const existing = head.querySelector('.sf-site');
    if (!site) { existing?.remove(); markBare(); return; }
    if (existing) { existing.textContent = site; existing.title = site; return; }
    toggle.before(sfNode('span', { class: 'sf-site', title: site }, site));
    markBare();
  };
  try {
    const cached = JSON.parse(sessionStorage.getItem('sf.sidebar.links') || 'null');
    if (cached && Array.isArray(cached.links)) {
      const planKeys = new Set(SF_PLAN.map(([k]) => k));
      renderLinks((main ? cached.links.filter(([k]) => !planKeys.has(k)) : cached.links).filter(sfLinkOn));
      if (cached.user) lock.textContent = t('chrome.signout.user', { user: cached.user });
      if (cached.site) setSite(cached.site);
    }
  } catch { /* storage blocked */ }

  let me;
  try { me = await sfMe(); } catch { return; }
  sfNavigationTree(sidebar, me.username);
  const mode = sfNode('div', {class:'sf-modes', role:'group', 'aria-label':t('prefs.tools')});
  let lastMode;
  const reflect = (prefs) => {
    const advanced = prefs.tools === 'advanced';
    if (lastMode === advanced) return;
    lastMode = advanced;
    for (const b of mode.children) b.setAttribute('aria-pressed', String(b.dataset.tools === (advanced ? 'advanced' : 'simple')));
    for (const group of sidebar.querySelectorAll('details.sf-options')) {
      const changed = [...group.querySelectorAll('input,select')].some(field => {
        if (field.type === 'checkbox') return field.checked !== field.defaultChecked;
        if (field.tagName === 'SELECT') return field.selectedIndex > 0;
        return field.value !== field.defaultValue;
      });
      if (advanced || !changed) group.open = advanced;
    }
  };
  for (const [tools, label] of [['simple', t('prefs.simple')], ['advanced', t('prefs.advanced')]]) {
    mode.append(sfNode('button', {type:'button', 'data-tools':tools, onclick:() => {
      const prefs = {...sfPrefsRead(me.username), tools};
      sfPrefsApply(prefs);
      sfPrefsSave(prefs, me.username);
    }}, label));
  }
  account.before(mode);
  reflect(sfPrefsRead(me.username));
  document.addEventListener('sf:prefs', ev => reflect(ev.detail));
  const perms = new Set(me.permissions || []);
  const links = [...SF_PAGES, ...(main ? [] : SF_PLAN)].filter((link) => sfHasNeed(perms, link[3]) && sfLinkOn(link)).map((link) => link.slice(0, 4));
  if (!perms.has('hosts.view') && perms.has('search.files')) links.push(SF_SEARCH_PAGE);
  renderLinks(links);
  lock.textContent = me.username ? t('chrome.signout.user', { user: me.username }) : t('chrome.signout');
  setSite(me.site || '');
  account.before(sfTlsBadge(me.tls));
  try {
    if (!main) sessionStorage.setItem('sf.sidebar.links', JSON.stringify({ user: me.username || '', site: me.site || '', links }));
  } catch { /* storage blocked */ }
  if (!main) {
    sfSecurityChip(chip, () => { location.href = '/security'; }, () => perms.has('security.view'));
    sfNotificationChip(bell, () => { location.href = '/#/topo/notifications'; }, () => perms.has('deploy.view'));
  }
}
const sfSidebar = document.querySelector('.sf-sidebar');
if (sfSidebar) sfMountSidebar(sfSidebar);

/* ── About: the version, the licence, the warranty and what it can do on a host ── */
/* Opened from Preferences and the command palette. White label: no product name, and no link out to the project. The Apache licence and
   the third-party notices are shown in the dialog itself, from /api/licences. The version comes from /api/version; the dialog opens
   without it if that fails. */
async function sfAbout() {
  if (document.querySelector('dialog.sf-about')) return;
  const v = await getJSON('/api/version').catch(() => null);
  const id = `sf-dlg-${++sfSeq}`;
  const view = sfNode('pre', { class: 'sf-licence', tabindex: 0, hidden: true });
  const back = sfNode('button', { type: 'button', class: 'sf-btn ghost', hidden: true }, t('about.back'));
  const main = sfNode('div', { class: 'sf-about-main' });
  const show = async (which) => {
    main.hidden = true; view.hidden = false; back.hidden = false;
    view.textContent = t('about.loading');
    const got = await getJSON('/api/licences').catch(() => null);
    view.textContent = got && typeof got[which] === 'string' ? got[which] : t('about.unavailable');
    view.focus();
  };
  back.addEventListener('click', () => { main.hidden = false; view.hidden = true; back.hidden = true; });
  const open = (which, label) => sfNode('button', { type: 'button', class: 'sf-btn ghost', onclick: () => show(which) }, label);
  main.append(
    v && v.version ? sfNode('p', { class: 'muted small' }, t('about.version', { version: v.version })) : '',
    sfNode('p', {}, t('about.licence')),
    sfNode('p', {}, t('about.warranty')),
    sfNode('p', {}, t('about.root')),
    sfNode('div', { class: 'sf-actions sf-about-links' }, open('licence', t('about.licence.link')), open('third_party', t('about.thirdparty'))));
  const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, t('about.title')), main, view,
    sfNode('div', { class: 'sf-actions' }, back, sfNode('button', { type: 'submit', class: 'sf-btn pri' }, t('prefs.done'))));
  const dlg = sfModal(form, id);
  dlg.classList.add('sf-about');
  dlg.querySelector('button[type=submit]').focus();
}

/* ── This server's name and logo (white label) ─────────────────────── */
/* For an account with settings.manage, from Preferences: the display name every page and alert shows, and an optional logo and favicon
   (SVG or PNG; the server cleans an SVG and limits the size). Blank name: no name anywhere, and the brand slot is left out. */
const SF_BRAND_LIMITS = { logo: 256 << 10, favicon: 64 << 10 };
function sfReadImage(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve({ type: file.type, data: String(r.result).split(',', 2)[1] || '' });
    r.onerror = () => reject(new Error(t('brand.unreadable')));
    r.readAsDataURL(file);
  });
}
async function sfBrandingDialog() {
  if (document.querySelector('dialog.sf-branding')) return;
  const cur = await getJSON('/api/branding').catch(() => ({}));
  const id = `sf-dlg-${++sfSeq}`;
  const name = sfNode('input', { type: 'text', id: 'sf-brand-name', maxlength: 64, autocomplete: 'off', value: cur.name || '' });
  const msg = sfNode('p', { class: 'sf-err', role: 'alert', hidden: true });
  const picker = (kind) => {
    const file = sfNode('input', { type: 'file', id: `sf-brand-${kind}`, accept: 'image/svg+xml,image/png' });
    const clear = sfNode('input', { type: 'checkbox', id: `sf-brand-${kind}-clear` });
    const now = cur[kind] ? sfNode('img', { class: 'sf-brand-preview', src: cur[kind], alt: t(`brand.${kind}.current`) }) : sfNode('span', { class: 'muted small' }, t('brand.none'));
    const row = sfNode('fieldset', {}, sfNode('legend', {}, t(`brand.${kind}`)), now,
      sfNode('label', { class: 'field col' }, sfNode('span', {}, t('brand.file', { kib: SF_BRAND_LIMITS[kind] >> 10 })), file),
      cur[kind] ? sfNode('label', {}, clear, sfNode('span', {}, t('brand.remove'))) : null);
    return { row, file, clear };
  };
  const logo = picker('logo'), icon = picker('favicon');
  const save = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, t('brand.save'));
  const cancel = sfNode('button', { type: 'button', class: 'sf-btn ghost', onclick: () => save.closest('dialog')?.close() }, t('brand.cancel'));
  const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, t('brand.title')),
    sfNode('p', { class: 'muted small' }, t('brand.what')),
    sfNode('label', { class: 'field col' }, sfNode('span', {}, t('brand.name')), name),
    logo.row, icon.row, msg, sfNode('div', { class: 'sf-actions' }, cancel, save));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    msg.hidden = true;
    const body = { name: name.value.trim() };
    try {
      for (const [kind, p] of [['logo', logo], ['favicon', icon]]) {
        const f = p.file.files[0];
        if (f) {
          if (f.size > SF_BRAND_LIMITS[kind]) throw new Error(t('brand.toolarge', { kib: SF_BRAND_LIMITS[kind] >> 10 }));
          body[kind] = await sfReadImage(f);
        } else if (p.clear.checked) body[kind] = null;
      }
      await api('/api/settings/branding', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      announce(t('brand.saved'));
      location.reload();              // the server writes the name into every page it serves
    } catch (err) {
      msg.textContent = err.message || String(err);
      msg.hidden = false;
    }
  });
  const dlg = sfModal(form, id);
  dlg.classList.add('sf-branding');
  name.focus();
}

/* ── Preferences: how this browser shows the page ──────────────────── */
/* Theme, density and reduced motion, kept in this browser for the account (kernel.js: sfPrefsRead, sfPrefsApply, sfPrefsSave), and applied as
   they are chosen. Nothing here goes to the server. Opened from the user menu, the main page's header and the command palette. */
const SF_PREF_FIELDS = [
  ['tools', t('prefs.tools'), [['simple', t('prefs.simple')], ['advanced', t('prefs.advanced')]]],
  ['theme', t('prefs.theme'), [['system', t('prefs.system')], ['light', t('prefs.theme.light')], ['dark', t('prefs.theme.dark')]]],
  ['density', t('prefs.density'), [['comfortable', t('prefs.density.comfortable')], ['compact', t('prefs.density.compact')]]],
  ['motion', t('prefs.motion'), [['system', t('prefs.system')], ['reduce', t('prefs.motion.reduce')]]],
  ['landing', t('prefs.landing'), [['map', t('prefs.landing.map')], ['datacenter', t('prefs.landing.datacenter')]]],
];

/* The landing page (a preference): someone who chose the Datacenter page lands there when a browser tab first opens a signed-in page at /
   (signing in, a bookmark, a new tab), and not later in that tab, so the Topology link still opens the map. The mark is per tab
   (sessionStorage) and is cleared when the session ends (session.js). The server sends no referrer, so it cannot be told that way. */
function sfLandingRedirect() {
  let landed = true, who = '';
  try {
    landed = sessionStorage.getItem('sf.landed') === '1';
    sessionStorage.setItem('sf.landed', '1');
    who = localStorage.getItem('sf.prefs.who') || '';
  } catch { return; }
  if (landed || location.pathname !== '/' || location.hash || location.search) return;
  if (sfPrefsRead(who).landing === 'datacenter') location.replace('/datacenter');
}
if (sfSidebar) sfLandingRedirect();
async function sfPreferences() {
  if (document.querySelector('dialog.sf-prefs')) return;
  let user = '';
  try { user = (await sfMe()).username || ''; } catch { return; }
  const prefs = sfPrefsRead(user);
  const id = `sf-dlg-${++sfSeq}`;
  const radios = new Map();
  const change = (name, value) => { prefs[name] = value; sfPrefsApply(prefs); sfPrefsSave(prefs, user); };
  const groups = SF_PREF_FIELDS.map(([name, legend, options]) => sfNode('fieldset', {}, sfNode('legend', {}, legend), options.map(([value, label]) => {
    const input = sfNode('input', { type: 'radio', name: `pref-${name}`, value, checked: prefs[name] === value });
    input.addEventListener('change', () => change(name, value));
    radios.set(`${name}:${value}`, input);
    return sfNode('label', {}, input, sfNode('span', {}, label));
  })));
  const reset = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, t('prefs.reset'));
  reset.addEventListener('click', () => {
    for (const [name, choices] of Object.entries(SF_PREF_CHOICES)) { change(name, choices[0]); radios.get(`${name}:${choices[0]}`).checked = true; }
    announce(t('prefs.reset.done'));
  });
  const about = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, t('about.title'));
  about.addEventListener('click', () => { about.closest('dialog')?.close(); sfAbout(); });
  let brand = null;
  try {
    if ((await sfMe()).permissions?.includes('settings.manage')) {
      brand = sfNode('button', { type: 'button', id: 'sf-brand-open', class: 'sf-btn ghost' }, t('brand.open'));
      brand.addEventListener('click', () => { brand.closest('dialog')?.close(); sfBrandingDialog(); });
    }
  } catch { /* no account: no button */ }
  const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, t('chrome.prefs')),
    sfNode('p', { class: 'muted small' }, t('prefs.where', { user })),
    groups, sfNode('div', { class: 'sf-actions' }, reset, brand, about, sfNode('button', { type: 'submit', class: 'sf-btn pri' }, t('prefs.done'))));
  const dlg = sfModal(form, id);
  dlg.classList.add('sf-prefs');
  radios.values().next().value.focus();
}

/* ── what the command palette offers besides the shortcuts ─────────── */
let sfPerms = null;
sfMe().then((me) => { sfPerms = new Set(me.permissions || []); }).catch(() => { /* a 401 has already sent the page to /login */ });
sfPaletteSource(() => {
  if (!sfPerms) return [];
  const mainHasPanels = !!document.querySelector('.tabs button[data-tab]');            // there the panels are offered by the page itself
  const items = [...SF_PAGES, SF_SEARCH_PAGE, ...(mainHasPanels ? [] : SF_PLAN)]
    .filter((link) => sfHasNeed(sfPerms, link[3]) && sfLinkOn(link) && link[1] !== location.pathname)
    .map(([, href, label]) => ({ label: t('palette.goto', { label }), hint: t('palette.page'), run: () => { location.href = href; } }));
  if (sfPerms.has('settings.manage') && location.pathname !== '/admin') {
    items.push({ label: t('palette.goto', { label: t('features.title') }), hint: t('palette.page'), run: () => { location.href = '/admin#/features'; } });
  }
  if (sfPerms.has('devices.view') && sfFeatureOn('network')) {
    items.push({ label: 'Go to Network Map', hint: 'Map', run: () => { if (location.pathname === '/manage' && typeof setView === 'function') setView('map'); else location.href = '/manage#/map'; } });
    items.push({ label: 'Go to Firewall', hint: 'Firewall', run: () => { if (location.pathname === '/manage' && typeof openWinBox === 'function') openWinBox('firewall'); else location.href = '/manage#/winbox/firewall'; } });
  }
  if (sfPerms.has('netscan.view') && sfFeatureOn('network')) {
    items.push({ label: 'Go to Network Scan', hint: 'Scan', run: () => { if (location.pathname === '/manage' && typeof setView === 'function') setView('scan'); else location.href = '/manage#/scan'; } });
  }
  return items;
});
sfPaletteSource(() => [{ label: t('chrome.prefs'), hint: t('palette.prefs.hint'), run: sfPreferences }, { label: t('about.title'), hint: t('palette.about.hint'), run: sfAbout }, { label: t('chrome.lang'), hint: t('palette.lang.hint'), run: () => document.getElementById('sf-lang')?.focus() },
  { label: t('chrome.signout'), hint: t('palette.session'), run: sfSignOut }]);

/* ── first run: what to do on an empty install ─────────────────────── */
/* sfFirstRun(card, { user, steps: [{ label, detail, href, done }] }) fills a card that has an <ol>, a heading and a Dismiss button. Each step is a
   real link (into a panel, by the router's hash), and says "Done" or "To do" in words. The card goes away for good when the person dismisses it
   (remembered per account in this browser) and when every step is done. Returns whether it is showing. */
const sfFirstRunKey = (user) => `sf.firstrun.${user}`;
function sfFirstRun(card, { user = '', steps }) {
  const list = card.querySelector('ol'), dismiss = card.querySelector('button');
  if (sfRecall(sfFirstRunKey(user), false, user) || !steps.length || steps.every((s) => s.done)) { card.hidden = true; return false; }
  list.replaceChildren(...steps.map((s) => sfNode('li', { class: s.done ? 'done' : '' },
    sfNode('span', { class: 'frstate' }, s.done ? t('firstrun.done') : t('firstrun.todo')),
    sfNode('a', { href: s.href }, s.label), sfNode('span', { class: 'muted small' }, s.detail))));
  dismiss.onclick = () => {
    sfStash(sfFirstRunKey(user), true, user);
    card.hidden = true;
    announce(t('firstrun.dismissed'));
    card.parentElement?.focus?.();
  };
  card.hidden = false;
  return true;
}
