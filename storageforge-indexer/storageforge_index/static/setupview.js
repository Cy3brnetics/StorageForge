'use strict';
/* Admin → Setup (admin.html, adminpage.js): the three steps a fresh install goes through, each one done, skipped and come back to.
   1. The web authority (GET /api/setup/state, POST /api/setup/tls; the SSH authority with the existing POST /api/keys/ssh-ca).
   2. People invited in bulk (/api/setup/invites). A link is in the answer that made it and nowhere else: the page keeps the links made
      while it is open, to copy, show as a QR code or print, and forgets them when it is left.
   3. Servers connected in bulk (/api/setup/servers/...): keys fetched and confirmed in one table, then one result row per server.
   Every word comes from the catalog (setup.*): no product name (white label). */

const SETUP = { built: false, state: null, people: [], links: new Map(), hosts: [], batch: null, timer: null, pollFails: 0 };
const suEl = (id) => document.getElementById(id);

function suSay(id, message, ok = false) {
  const m = suEl(id);
  m.hidden = !message;
  m.className = `${ok ? 'st-ok' : 'st-failed'} small`;
  m.textContent = message || '';
}

function suBtn(label, fn, cls = 'btn sm', id = null) {
  const b = button(label, fn, cls);
  if (id) b.id = id;
  return b;
}

function suStep(key, n, ...body) {
  const skip = suBtn(t('setup.skip'), () => { det.open = false; const next = det.nextElementSibling; if (next && next.tagName === 'DETAILS') { next.open = true; next.querySelector('summary').focus(); } }, 'btn ghost sm');
  const det = sfNode('details', { id: `setup-step-${key}`, class: 'card stack setup-step', open: true },
    sfNode('summary', {}, sfNode('h2', { class: 'setup-step-title', style: 'display:inline' }, t('setup.step', { n, title: t(`setup.${key}.title`) }))),
    ...body, sfNode('div', { class: 'row end' }, skip));
  return det;
}

/* ── the page ────────────────────────────────────────────────────── */
function suBuild() {
  const box = suEl('setupbox');
  const progress = sfNode('ul', { id: 'setup-progress', class: 'setup-progress row wrap', 'aria-label': t('setup.progress'),
                                   style: 'list-style:none;margin:0;padding:0;gap:16px' },
    ['authority', 'people', 'servers'].map((k) => sfNode('li', { 'data-step': k })));
  const dismiss = suBtn(t('setup.dismiss'), suDismiss, 'btn ghost sm', 'setup-dismiss');
  box.replaceChildren(
    sfNode('div', { class: 'row wrap setup-head' }, progress, dismiss),
    sfNode('p', { id: 'setup-msg', class: 'small', role: 'status', hidden: true }),
    suBuildAuthority(), suBuildPeople(), suBuildServers());
  SETUP.built = true;
}

async function loadSetup() {
  if (!SETUP.built) suBuild();
  try {
    SETUP.state = await getJSON('/api/setup/state');
  } catch (err) { suSay('setup-msg', err.message); return; }
  suShowProgress();
  suShowAuthority();
  suLoadSsh();
  if (can('accounts.manage')) suLoadPeople();
}

function suShowProgress() {
  const st = SETUP.state;
  for (const li of suEl('setup-progress').children) {
    const k = li.dataset.step, done = !!st.done?.[k];
    li.className = done ? 'done' : 'todo muted';
    li.textContent = t(done ? 'setup.progress.done' : 'setup.progress.todo', { step: t(`setup.${k}.short`) });
  }
  const d = suEl('setup-dismiss');
  d.dataset.dismissed = String(!!st.dismissed);
  d.textContent = t(st.dismissed ? 'setup.undismiss' : 'setup.dismiss');
}

async function suDismiss() {
  const want = !SETUP.state?.dismissed;
  try {
    await postJSON('/api/setup/dismiss', { dismissed: want });
  } catch (err) { suSay('setup-msg', err.message); return; }
  SETUP.state.dismissed = want;
  suShowProgress();
  announce(t(want ? 'setup.dismissed' : 'setup.undismissed'));
}

/* ── 1. the certificate authority ────────────────────────────────── */
function suBuildAuthority() {
  const dl = (href, key) => sfNode('a', { class: 'btn sm', href, download: '' }, t(key));
  return suStep('authority', 1,
    sfNode('p', { id: 'setup-ca-lede', class: 'small' }),
    sfNode('p', { id: 'setup-ca-names', class: 'mono small' }),
    sfNode('p', { id: 'setup-ca-uncovered', class: 'st-warn small', hidden: true }),
    sfNode('div', { id: 'setup-ca-dlbox', class: 'stack', hidden: true },
      sfNode('div', { id: 'setup-ca-downloads', class: 'row wrap' },
        dl('/ca.cer', 'setup.ca.windows'), dl('/ca.mobileconfig', 'setup.ca.apple'), dl('/ca.crt', 'setup.ca.android'), dl('/ca.crt', 'setup.ca.linux')),
      sfNode('div', { class: 'row wrap' },
        sfNode('img', { id: 'setup-ca-qr', width: '160', height: '160', alt: t('setup.ca.qr.alt') }),
        sfNode('p', { class: 'muted small' }, t('setup.ca.qr'))),
      sfNode('p', { class: 'small' }, sfNode('span', {}, t('setup.ca.fingerprint')), ' ', sfNode('code', { id: 'setup-ca-fp', class: 'mono' }))),
    sfNode('div', { id: 'setup-ca-actions', class: 'row wrap' }),
    sfNode('p', { id: 'setup-ca-msg', class: 'small', role: 'status', hidden: true }),
    sfNode('h3', {}, t('setup.sshca.title')),
    sfNode('p', { class: 'muted small' }, t('setup.sshca.lede')),
    sfNode('div', { id: 'setup-sshca', class: 'row wrap' }),
    sfNode('p', { id: 'setup-sshca-msg', class: 'small', role: 'status', hidden: true }));
}

function suShowAuthority() {
  const tls = SETUP.state.tls || {};
  const authority = tls.mode === 'authority';
  const lede = suEl('setup-ca-lede');
  lede.textContent = authority ? t('setup.ca.signs') : tls.mode === 'self-signed' ? t('setup.ca.selfsigned') : t('setup.ca.nostate');
  suEl('setup-ca-names').textContent = [...(tls.names || []), ...(tls.addresses || [])].join(', ');
  const uncovered = tls.uncovered || [];
  const warn = suEl('setup-ca-uncovered');
  warn.hidden = !(authority && uncovered.length);
  warn.textContent = t('setup.ca.uncovered', { names: uncovered.join(', ') });
  suEl('setup-ca-dlbox').hidden = !authority;
  suEl('setup-ca-fp').textContent = authority ? (tls.ca_fingerprint || '') : '';
  const qr = suEl('setup-ca-qr');
  qr.hidden = !SETUP.state.ca_qr_svg;
  if (SETUP.state.ca_qr_svg) qr.src = `data:image/svg+xml;utf8,${encodeURIComponent(SETUP.state.ca_qr_svg)}`;
  const actions = suEl('setup-ca-actions');
  actions.replaceChildren();
  if (tls.error) suSay('setup-ca-msg', tls.error);
  if (!can('settings.manage') || !tls.mode) return;
  if (authority) {
    actions.append(suBtn(t('setup.ca.reissue'), () => suTls('reissue'), 'btn sm', 'setup-ca-reissue'));
    if (uncovered.length) actions.append(suBtn(t('setup.ca.new'), () => suTls('new-authority'), 'btn sm danger', 'setup-ca-new'));
  } else {
    actions.append(suBtn(t('setup.ca.switch'), () => suTls('switch'), 'btn pri sm', 'setup-ca-switch'));
  }
}

async function suTls(kind) {
  if (kind !== 'reissue') {
    const ok = await confirmDialog({ title: t(`setup.ca.${kind}.title`), body: t(`setup.ca.${kind}.body`), confirm: t(`setup.ca.${kind}.confirm`),
                                     danger: kind === 'new-authority' });
    if (!ok) return;
  }
  try {
    await postJSON('/api/setup/tls', { kind });
    suSay('setup-ca-msg', t('setup.ca.asked'), true);
  } catch (err) { suSay('setup-ca-msg', err.message); }
}

async function suLoadSsh() {
  const box = suEl('setup-sshca');
  if (!can('keys.view')) { box.replaceChildren(sfNode('span', { class: 'muted small' }, t('setup.sshca.cannot'))); return; }
  let ca = null;
  try { ca = (await getJSON('/api/keys/ssh-ca')).ca; } catch (err) { suSay('setup-sshca-msg', err.message); return; }
  if (ca) {
    box.replaceChildren(sfNode('span', { class: 'small' }, t('setup.sshca.made')), ' ', sfNode('code', { id: 'setup-sshca-fp', class: 'mono' }, ca.fingerprint));
    return;
  }
  box.replaceChildren(sfNode('span', { class: 'muted small' }, t('setup.sshca.none')));
  if (can('keys.manage')) {
    box.append(suBtn(t('setup.sshca.create'), async () => {
      try {
        await postJSON('/api/keys/ssh-ca', {});
        suSay('setup-sshca-msg', t('setup.sshca.created'), true);
      } catch (err) { suSay('setup-sshca-msg', err.message); return; }
      suLoadSsh();
    }, 'btn pri sm', 'setup-sshca-create'));
  }
}

/* ── 2. people ───────────────────────────────────────────────────── */
function suBuildPeople() {
  if (!can('accounts.manage')) return suStep('people', 2, sfNode('p', { class: 'muted small' }, t('setup.people.cannot')));
  const days = sfNode('select', { id: 'setup-people-days' },
    [1, 3, 7, 14, 30].map((d) => sfNode('option', { value: String(d), selected: d === 7 }, t('setup.people.days', { n: d }))));
  const codeLink = sfNode('a', { href: '/account/code', target: '_blank', rel: 'noopener' }, t('setup.people.codepage'));
  return suStep('people', 2,
    sfNode('p', { class: 'small' }, t('setup.people.lede')),
    sfNode('label', { class: 'field col' }, sfNode('span', {}, t('setup.people.paste')),
      sfNode('textarea', { id: 'setup-people-text', rows: 5, class: 'mono', spellcheck: false, autocomplete: 'off', placeholder: t('setup.people.placeholder') })),
    sfNode('div', { class: 'row wrap' },
      sfNode('label', { class: 'field' }, sfNode('span', {}, t('setup.people.last')), days),
      sfNode('label', { class: 'check' }, sfNode('input', { id: 'setup-people-device', type: 'checkbox' }), ' ', t('setup.people.device'))),
    sfNode('div', { class: 'row wrap' }, suBtn(t('setup.people.create'), suCreateInvites, 'btn pri', 'setup-people-create')),
    sfNode('p', { id: 'setup-people-msg', class: 'small', role: 'status', hidden: true }),
    sfNode('ul', { id: 'setup-people-errors', class: 'small' }),
    sfNode('p', { class: 'muted small' }, t('setup.people.code'), ' ', codeLink),
    sfNode('p', { id: 'setup-people-receiver', class: 'st-warn small', role: 'status', hidden: true }, t('setup.people.receiverdown')),
    sfNode('div', { class: 'row wrap' }, suBtn(t('setup.people.print'), suPrint, 'btn sm', 'setup-people-print')),
    sfNode('div', { class: 'mw-table-wrap' }, sfNode('table', { id: 'setup-people-table', class: 'mw-table' },
      sfNode('thead', {}, sfNode('tr', {}, ['name', 'role', 'status', 'actions'].map((c) => sfNode('th', { scope: 'col' }, t(`setup.people.col.${c}`))))),
      sfNode('tbody', {}))));
}

async function suLoadPeople() {
  try {
    SETUP.people = (await getJSON('/api/setup/invites')).people || [];
  } catch (err) { suSay('setup-people-msg', err.message); return; }
  suShowPeople();
}

function suShowPeople() {
  const down = suEl('setup-people-receiver');
  if (down) down.hidden = SETUP.state?.codes !== 'down';
  const body = suEl('setup-people-table').tBodies[0];
  body.replaceChildren(...SETUP.people.map(suPersonRow));
  suEl('setup-people-print').disabled = !SETUP.links.size;
}

function suPersonRow(p) {
  const link = SETUP.links.get(p.username);
  const open = p.status === 'invited' || p.status === 'expired';
  const status = [t(`setup.people.status.${p.status}`)];
  if (p.status === 'invited' && p.password_set) status.push(t('setup.people.pwset'));
  const actions = sfNode('td', { class: 'row wrap' },
    link ? suBtn(t('setup.people.copy'), () => suCopy(link.url), 'btn ghost sm setup-copy') : null,
    link && link.qr_svg ? suBtn(t('setup.people.qr'), () => suQr(p.username, link), 'btn ghost sm setup-qr') : null,
    open && !p.password_set ? suBtn(t('setup.people.renew'), () => suRenew(p), 'btn ghost sm setup-renew') : null,
    open && !p.password_set ? suBtn(t('setup.people.revoke'), () => suRevoke(p), 'btn ghost sm danger setup-revoke') : null,
    p.status === 'invited' && p.password_set ? suBtn(t('setup.people.showcode'), () => suShowCode(p), 'btn ghost sm setup-code') : null);
  return sfNode('tr', { 'data-user': p.username, 'data-link': link ? link.url : null },
    sfNode('td', {}, p.username, p.email && !p.email.endsWith('@invite.invalid') ? sfNode('div', { class: 'muted small' }, p.email) : null),
    sfNode('td', {}, p.role), sfNode('td', {}, status.join(' · ')), actions);
}

async function suCreateInvites() {
  const text = suEl('setup-people-text').value;
  if (!text.trim()) { suSay('setup-people-msg', t('setup.people.empty')); return; }
  let got;
  try {
    got = await (await postJSON('/api/setup/invites', { text, days: Number(suEl('setup-people-days').value),
                                                         offer_device: suEl('setup-people-device').checked })).json();
  } catch (err) { suSay('setup-people-msg', err.message); return; }
  const made = (got.results || []).filter((r) => r.ok);
  for (const r of made) SETUP.links.set(r.username, { url: r.url, qr_svg: r.qr_svg });
  const refused = (got.results || []).filter((r) => !r.ok);
  const errors = [...(got.errors || []).map((e) => (e.line ? t('setup.people.lineerror', { line: e.line, text: e.text, reason: e.reason }) : e.reason)),
                  ...refused.map((r) => t('setup.people.refused', { name: r.username, reason: r.reason }))];
  suEl('setup-people-errors').replaceChildren(...errors.map((e) => sfNode('li', { class: 'st-failed' }, e)));
  suSay('setup-people-msg', t('setup.people.made', { n: made.length }), true);
  if (made.length && !errors.length) suEl('setup-people-text').value = '';
  await suLoadPeople();
  suRefreshState();
}

async function suRenew(p) {
  let got;
  try {
    got = await (await postJSON(`/api/setup/invites/${encodeURIComponent(p.username)}/renew`, { days: Number(suEl('setup-people-days').value) })).json();
  } catch (err) { suSay('setup-people-msg', err.message); return; }
  SETUP.links.set(got.username, { url: got.url, qr_svg: got.qr_svg });
  suSay('setup-people-msg', t('setup.people.renewed', { name: got.username }), true);
  await suLoadPeople();
}

async function suRevoke(p) {
  const ok = await confirmDialog({ title: t('setup.people.revoke.title', { name: p.username }), body: t('setup.people.revoke.body'),
                                   confirm: t('setup.people.revoke'), danger: true });
  if (!ok) return;
  try {
    await postJSON(`/api/setup/invites/${encodeURIComponent(p.username)}/revoke`, {});
  } catch (err) { suSay('setup-people-msg', err.message); return; }
  SETUP.links.delete(p.username);
  suSay('setup-people-msg', t('setup.people.revoked', { name: p.username }), true);
  await suLoadPeople();
  suRefreshState();
}

async function suShowCode(p) {
  let got;
  try { got = await getJSON(`/api/setup/codes?user=${encodeURIComponent(p.username)}`); } catch (err) { suSay('setup-people-msg', err.message); return; }
  await noticeDialog({ title: t('setup.people.code.title', { name: got.username }),
                       body: got.code ? t('setup.people.code.is', { code: got.code }) : t('setup.people.code.none') });
}

async function suCopy(url) {
  try {
    await navigator.clipboard.writeText(url);
    announce(t('setup.people.copied'));
    notify(t('setup.people.copied'));
  } catch {
    await noticeDialog({ title: t('setup.people.copyhand'), body: url });       // no clipboard here: the link to copy by hand
  }
}

function suQrImg(svg, doc = document) {
  const img = doc.createElement('img');
  img.src = `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
  img.width = 200;
  img.height = 200;
  img.alt = t('setup.people.qr.alt');
  return img;
}

function suQr(name, link) {
  const id = `setup-qr-${++sfSeq}`;
  const ok = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, t('setup.close'));
  const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, t('setup.people.qr.title', { name })), suQrImg(link.qr_svg),
    sfNode('p', { class: 'mono small' }, link.url), sfNode('div', { class: 'sf-actions' }, ok));
  const dlg = sfModal(form, id);
  form.addEventListener('submit', (ev) => { ev.preventDefault(); dlg.close(); });
  ok.focus();
}

/* A sheet of every link made on this page, with its QR code, to print and hand out: built with DOM calls in a window of its own. */
function suPrint() {
  if (!SETUP.links.size) return;
  const w = window.open('', '_blank');
  if (!w) { suSay('setup-people-msg', t('setup.people.popup')); return; }
  const d = w.document;
  d.title = t('setup.people.sheet');
  const node = (tag, style, ...kids) => { const e = d.createElement(tag); if (style) e.setAttribute('style', style); e.append(...kids); return e; };
  const body = node('main', 'font-family:sans-serif;max-width:720px;margin:24px auto');
  body.append(node('h1', 'font-size:20px', t('setup.people.sheet')), node('p', 'font-size:13px', t('setup.people.sheet.lede')));
  for (const [name, link] of SETUP.links) {
    const role = SETUP.people.find((p) => p.username === name)?.role || '';
    body.append(node('section', 'display:flex;gap:16px;align-items:center;break-inside:avoid;border-top:1px solid #999;padding:12px 0',
      link.qr_svg ? suQrImg(link.qr_svg, d) : '',
      node('div', '', node('h2', 'font-size:16px;margin:0 0 4px', name), node('p', 'font-size:12px;margin:0 0 4px', role),
        node('p', 'font-family:monospace;font-size:11px;word-break:break-all;margin:0', link.url))));
  }
  const print = node('button', 'margin-top:16px', t('setup.people.print'));
  print.type = 'button';
  print.addEventListener('click', () => w.print());
  body.append(print);
  d.body.replaceChildren(body);
}

/* ── 3. servers ──────────────────────────────────────────────────── */
function suBuildServers() {
  if (!can('keys.manage')) return suStep('servers', 3, sfNode('p', { class: 'muted small' }, t('setup.servers.cannot')));
  const opt = (key, checked, disabled = false) => sfNode('label', { class: 'check' },
    sfNode('input', { id: `setup-opt-${key}`, type: 'checkbox', checked, disabled }), ' ', t(`setup.servers.opt.${key}`));
  const pwMode = (value, checked, label) => sfNode('label', { class: 'check' },
    sfNode('input', { type: 'radio', name: 'setup-pwmode', id: `setup-pw-${value}`, value, checked, onchange: suPwMode }), ' ', label);
  const step = suStep('servers', 3,
    sfNode('p', { class: 'small' }, t('setup.servers.lede')),
    sfNode('label', { class: 'field col' }, sfNode('span', {}, t('setup.servers.paste')),
      sfNode('textarea', { id: 'setup-servers-text', rows: 4, class: 'mono', spellcheck: false, autocomplete: 'off', placeholder: t('setup.servers.placeholder') })),
    sfNode('div', { class: 'row wrap' },
      sfNode('label', { class: 'field' }, sfNode('span', {}, t('setup.servers.user')),
        sfNode('input', { id: 'setup-servers-user', type: 'text', value: 'root', autocomplete: 'off', spellcheck: false, size: 12 })),
      can('netscan.view') ? suBtn(t('setup.servers.pick'), suPick, 'btn ghost sm', 'setup-servers-pick') : null),
    sfNode('details', { id: 'setup-servers-fpbox' }, sfNode('summary', {}, t('setup.servers.fps')),
      sfNode('p', { class: 'muted small' }, t('setup.servers.fps.lede')),
      sfNode('textarea', { id: 'setup-servers-fps', rows: 4, class: 'mono', style: 'width:100%', spellcheck: false, autocomplete: 'off', 'aria-label': t('setup.servers.fps') })),
    sfNode('div', { class: 'row wrap' }, suBtn(t('setup.servers.fetch'), suFetch, 'btn pri', 'setup-servers-fetch')),
    sfNode('p', { id: 'setup-servers-msg', class: 'small', role: 'status', hidden: true }),
    sfNode('ul', { id: 'setup-servers-errors', class: 'small' }),
    sfNode('div', { id: 'setup-servers-confirm', class: 'stack', hidden: true },
      sfNode('div', { class: 'mw-table-wrap' }, sfNode('table', { id: 'setup-servers-keys', class: 'mw-table' },
        sfNode('thead', {}, sfNode('tr', {}, ['host', 'type', 'fingerprint', 'check', 'confirm'].map((c) => sfNode('th', { scope: 'col' }, t(`setup.servers.col.${c}`))))),
        sfNode('tbody', {}))),
      sfNode('fieldset', { class: 'stack' }, sfNode('legend', {}, t('setup.servers.password')),
        pwMode('same', true, t('setup.servers.pw.same')),
        sfNode('input', { id: 'setup-pw', type: 'password', autocomplete: 'off', 'aria-label': t('setup.servers.pw.same'),
                          'data-1p-ignore': '', 'data-lpignore': 'true', 'data-bwignore': 'true' }),
        pwMode('per', false, t('setup.servers.pw.per')),
        sfNode('textarea', { id: 'setup-pw-csv', rows: 3, class: 'mono', hidden: true, spellcheck: false, autocomplete: 'off',
                             'aria-label': t('setup.servers.pw.per'), placeholder: 'nas-01,password' })),
      sfNode('fieldset', { class: 'row wrap' }, sfNode('legend', {}, t('setup.servers.options')),
        opt('trust_ca', true), opt('scan', true), opt('agent', false, true), opt('join', false, true)),
      sfNode('p', { class: 'muted small' }, t('setup.servers.notyet')),
      sfNode('div', { class: 'row wrap' }, suBtn(t('setup.servers.connect'), suConnect, 'btn pri', 'setup-servers-connect'))),
    sfNode('div', { class: 'mw-table-wrap' }, sfNode('table', { id: 'setup-servers-results', class: 'mw-table', hidden: true },
      sfNode('thead', {}, sfNode('tr', {}, ['host', 'key', 'authority', 'scanned', 'result'].map((c) => sfNode('th', { scope: 'col' }, t(`setup.servers.res.${c}`))))),
      sfNode('tbody', {}))));
  // the authority's plan names a server by what its scan found: no trust without the scan
  step.querySelector('#setup-opt-scan').addEventListener('change', (ev) => {
    const trust = step.querySelector('#setup-opt-trust_ca');
    trust.disabled = !ev.target.checked;
    if (!ev.target.checked) trust.checked = false;
  });
  return step;
}

function suPwMode() {
  const per = suEl('setup-pw-per').checked;
  suEl('setup-pw').hidden = per;
  suEl('setup-pw-csv').hidden = !per;
}

async function suPick() {
  let got;
  try { got = await getJSON('/api/netscan'); } catch (err) { suSay('setup-servers-msg', err.message); return; }
  const found = (got.results?.hosts || []).filter((h) => h.link && h.link.kind === 'unknown' && h.link.ssh).map((h) => h.ip);
  if (!found.length) { suSay('setup-servers-msg', t('setup.servers.picknone')); return; }
  const area = suEl('setup-servers-text');
  const have = new Set(area.value.split(/[\s,;]+/).filter(Boolean));
  area.value = [area.value.trim(), ...found.filter((ip) => !have.has(ip))].filter(Boolean).join('\n');
  suSay('setup-servers-msg', t('setup.servers.picked', { n: found.length }), true);
}

async function suFetch() {
  const text = suEl('setup-servers-text').value;
  if (!text.trim()) { suSay('setup-servers-msg', t('setup.servers.empty')); return; }
  let got;
  try {
    got = await (await postJSON('/api/setup/servers/keys', { text, fingerprints: suEl('setup-servers-fps').value,
                                                             user: suEl('setup-servers-user').value.trim() || 'root' })).json();
  } catch (err) {
    suEl('setup-servers-errors').replaceChildren(...(err.body?.errors || []).map(suParseError));
    suSay('setup-servers-msg', err.message);
    return;
  }
  SETUP.hosts = got.hosts || [];
  suEl('setup-servers-errors').replaceChildren(...(got.errors || []).map(suParseError));
  suSay('setup-servers-msg', t('setup.servers.fetched', { n: SETUP.hosts.filter((h) => h.keys.length).length }), true);
  suShowKeys();
}

function suParseError(e) {
  return sfNode('li', { class: 'st-failed' }, t('setup.servers.lineerror', { line: e.line, text: e.text, reason: e.reason }));
}

/* The key a server's row confirms: a matched one first, else one to compare by eye; a key the pasted list refuses never. */
function suConfirmable(h) {
  return h.keys.find((k) => k.match === 'yes') || h.keys.find((k) => !k.refused) || null;
}

function suShowKeys(refusedByApi = {}) {
  const body = suEl('setup-servers-keys').tBodies[0];
  body.replaceChildren(...SETUP.hosts.map((h) => {
    const where = h.port === 22 ? h.host : `${h.host}:${h.port}`;
    const pick = suConfirmable(h);
    const reasons = [...new Set(h.keys.filter((k) => k.refused).map((k) => k.refused))];
    const apiWhy = refusedByApi[`${h.host.toLowerCase()}:${h.port}`];
    let check;
    if (h.error) check = sfNode('span', { class: 'st-failed' }, h.error);
    else if (apiWhy) check = sfNode('span', { class: 'st-failed' }, t('setup.servers.refused', { reason: apiWhy }));
    else if (!pick) check = sfNode('span', { class: 'st-failed' }, t('setup.servers.refused', { reason: reasons.join('; ') }));
    else check = sfNode('span', { class: pick.match === 'yes' ? 'st-ok' : 'muted' }, t(pick.match === 'yes' ? 'setup.servers.matches' : 'setup.servers.byeye'));
    const box = pick && !h.error && !apiWhy
      ? sfNode('input', { type: 'checkbox', checked: pick.match === 'yes', 'aria-label': t('setup.servers.confirmone', { host: where }) })
      : null;
    if (box) box.dataset.fingerprint = pick.fingerprint;
    return sfNode('tr', { 'data-host': h.host, 'data-port': String(h.port) },
      sfNode('td', {}, where, sfNode('div', { class: 'muted small' }, h.user)),
      sfNode('td', {}, h.keys.map((k) => sfNode('div', {}, k.type))),
      sfNode('td', {}, h.keys.map((k) => sfNode('div', {}, sfNode('code', { class: 'mono small', style: k.refused ? 'text-decoration:line-through' : null }, k.fingerprint)))),
      sfNode('td', { class: 'small' }, check, reasons.length && pick ? sfNode('div', { class: 'st-failed small' }, reasons.join('; ')) : null),
      sfNode('td', {}, box));
  }));
  suEl('setup-servers-confirm').hidden = !SETUP.hosts.length;
}

function suPasswords() {
  if (suEl('setup-pw-per').checked) {
    const csv = suEl('setup-pw-csv').value;
    return csv.trim() ? { passwords_csv: csv } : null;
  }
  const pw = suEl('setup-pw').value;
  return pw ? { password: pw } : null;
}

async function suConnect() {
  const rows = [];
  for (const tr of suEl('setup-servers-keys').tBodies[0].rows) {
    const box = tr.querySelector('input[type=checkbox]');
    if (!box || !box.checked) continue;
    const h = SETUP.hosts.find((x) => x.host === tr.dataset.host && String(x.port) === tr.dataset.port);
    rows.push({ host: h.host, port: h.port, user: h.user, fingerprint: box.dataset.fingerprint });
  }
  if (!rows.length) { suSay('setup-servers-msg', t('setup.servers.noneconfirmed')); return; }
  const passwords = suPasswords();
  if (!passwords) { suSay('setup-servers-msg', t('setup.servers.nopassword')); return; }
  const options = { trust_ca: suEl('setup-opt-trust_ca').checked, scan: suEl('setup-opt-scan').checked };
  let got;
  try {
    got = await (await postJSON('/api/setup/servers/connect', { rows, ...passwords, options })).json();
  } catch (err) {
    const refused = Object.fromEntries((err.body?.refused || []).map((r) => [`${r.host.toLowerCase()}:${r.port}`, r.reason]));
    if (Object.keys(refused).length) suShowKeys(refused);
    suSay('setup-servers-msg', err.message);
    return;
  } finally {
    suEl('setup-pw').value = '';
    suEl('setup-pw-csv').value = '';
  }
  suSay('setup-servers-msg', t('setup.servers.started', { n: rows.length }), true);
  SETUP.batch = { batch_id: got.batch_id, state: 'running', rows: [] };
  suPoll(0);
}

/* The batch read again every 2 s while it runs. A failed read (a network blip, the server restarting) is tried again later, waiting
   longer each time; after SU_POLL_TRIES in a row the page stops and offers Check again: the batch goes on on the server either way. */
const SU_POLL_TRIES = 5;

function suPoll(ms = 2000) {
  clearTimeout(SETUP.timer);
  SETUP.timer = setTimeout(async () => {
    if (!SETUP.batch || !suEl('setup-servers-results').isConnected) return;
    try {
      SETUP.batch = await getJSON(`/api/setup/servers/${SETUP.batch.batch_id}`);
    } catch (err) {
      SETUP.pollFails = (SETUP.pollFails || 0) + 1;
      if (SETUP.pollFails < SU_POLL_TRIES) {
        suSay('setup-servers-msg', t('setup.servers.lost'));
        suPoll(Math.min(2000 * 2 ** SETUP.pollFails, 30000));
      } else {
        suSay('setup-servers-msg', err.message);
        suEl('setup-servers-msg').append(' ', suBtn(t('setup.servers.checkagain'), () => { SETUP.pollFails = 0; suSay('setup-servers-msg', ''); suPoll(0); },
                                                    'btn ghost sm', 'setup-servers-check'));
      }
      return;
    }
    if (SETUP.pollFails) { SETUP.pollFails = 0; suSay('setup-servers-msg', ''); }
    suShowResults();
    if (SETUP.batch.state === 'running') suPoll();
    else suRefreshState();
  }, ms);
}

function suShowResults() {
  const b = SETUP.batch;
  const table = suEl('setup-servers-results');
  table.hidden = false;
  table.dataset.state = b.state;
  const yes = (v) => sfNode('span', { class: v ? 'st-ok' : 'muted' }, t(v ? 'setup.yes' : 'setup.no'));
  table.tBodies[0].replaceChildren(...b.rows.map((r) => {
    let authority;
    if (!b.options?.trust_ca) authority = sfNode('span', { class: 'muted' }, t('setup.servers.notasked'));
    // a saved plan is not trust: the hosts trust the authority once the plan is deployed from Changes
    else if (r.ca_trusted === 'planned') {
      authority = sfNode('span', {}, sfNode('span', { class: 'st-warn' }, t('setup.servers.planned')), ' ',
        sfNode('a', { class: 'setup-changes', href: '/#/topo/changes' }, t('setup.servers.openchanges')));
    } else authority = sfNode('span', { class: 'muted' }, t(r.state === 'done' || r.state === 'failed' ? 'setup.servers.notplanned' : 'setup.servers.waiting'));
    const scanned = !b.options?.scan ? t('setup.servers.notasked') : r.scanned ? t(`setup.servers.scan.${r.scanned}`) : r.scan_job ? t('setup.servers.scan.queued') : '—';
    const result = sfNode('td', { class: 'small' },
      sfNode('span', { class: r.state === 'done' ? 'st-ok' : r.state === 'failed' ? 'st-failed' : 'muted' }, t(`setup.servers.state.${r.state}`)),
      r.error ? sfNode('div', { class: 'st-failed' }, r.error) : null,
      r.state === 'failed' && b.state !== 'running' ? suBtn(t('setup.servers.retry'), () => suRetry(r), 'btn ghost sm setup-retry') : null);
    return sfNode('tr', { 'data-host': r.host, 'data-port': String(r.port) },
      sfNode('td', {}, r.port === 22 ? r.host : `${r.host}:${r.port}`), sfNode('td', {}, yes(r.key_installed)), sfNode('td', {}, authority),
      sfNode('td', {}, scanned), result);
  }));
}

/* The password again for a retry (none is kept), in a dialog of its own: taken as typed, spaces and all. */
function suAskPassword(r) {
  return new Promise((resolve) => {
    const id = `setup-pw-${++sfSeq}`;
    let answer = null;
    const input = sfNode('input', { type: 'password', required: true, autocomplete: 'off', 'data-1p-ignore': '', 'data-lpignore': 'true', 'data-bwignore': 'true' });
    const no = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, t('setup.cancel'));
    const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, t('setup.servers.retry.title', { host: r.host })),
      sfNode('p', { class: 'muted' }, t('setup.servers.retry.body')),
      sfNode('label', { class: 'sf-field' }, sfNode('span', {}, t('setup.servers.retry.password', { user: r.user, host: r.host })), input),
      sfNode('div', { class: 'sf-actions' }, no, sfNode('button', { type: 'submit', class: 'sf-btn pri' }, t('setup.servers.retry'))));
    const dlg = sfModal(form, id);
    form.addEventListener('submit', (ev) => { ev.preventDefault(); if (!input.value) return; answer = input.value; input.value = ''; dlg.close(); });
    no.addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => resolve(answer));
    input.focus();
  });
}

async function suRetry(r) {
  const password = await suAskPassword(r);
  if (!password) return;
  try {
    await postJSON(`/api/setup/servers/${SETUP.batch.batch_id}/retry`, { hosts: [{ host: r.host, port: r.port }], password });
  } catch (err) { suSay('setup-servers-msg', err.message); return; }
  SETUP.batch.state = 'running';
  suShowResults();
  suPoll(0);
}

async function suRefreshState() {
  try { SETUP.state = await getJSON('/api/setup/state'); } catch { return; }
  suShowProgress();
}
