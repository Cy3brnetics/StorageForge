// The edge controller's page. No build step and nothing from another site: this file, edge.html and edge.css. Every value from
// the server goes into the page as text (textContent), never as HTML. Who is signed in is the sign-in portal's business: the
// proxy in front of this page asks it about every request. Every change is a plan: made here, reviewed as a diff, applied only
// once the person confirms it is them again with their second factor (a code or a security key, checked by the portal's service).
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
let me = null;
let reviewing = null;
let auditBefore = null;
let brand = { display_name: '', logo: false };
const TITLES = { nodes: 'Nodes', tokens: 'Tokens', resources: 'Resources', lists: 'Rule lists', sites: 'Sites', network: 'Network', plans: 'Plans', audit: 'Audit log', settings: 'Settings', crypto: 'Crypto' };

// ── talking to the controller ───────────────────────────────────────
async function api(method, path, body) {
  const opts = { method, headers: { Accept: 'application/json' }, credentials: 'same-origin', redirect: 'manual' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  if (resp.type === 'opaqueredirect') { showSignin(); throw Object.assign(new Error('not signed in'), { status: 401 }); }
  let data = {};
  try { data = await resp.json(); } catch (_) { /* an empty answer */ }
  if (resp.status === 401) showSignin();
  if (!resp.ok) {
    const err = new Error(data.error || `the controller answered ${resp.status}`);
    err.status = resp.status;
    throw err;
  }
  return data;
}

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

const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : 'never');
const may = (perm) => !!me && me.permissions.includes(perm);

function say(node, text, good = false) {
  node.textContent = text;
  node.className = `msg ${good ? 'good' : 'bad'}`;
  node.hidden = !text;
}

function fill(table, rows) {
  const tbody = $('tbody', table);
  tbody.replaceChildren(...rows.map((cells) => el('tr', {}, ...cells.map((c) => el('td', {}, c)))));
  if (!rows.length) tbody.append(el('tr', {}, el('td', { colspan: String($('thead tr', table).children.length), class: 'muted' }, 'nothing yet')));
}

// ── a security key, for the portal's service to check ──────────────
const b64u = {
  dec: (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)),
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
};

async function touchKey(options) {
  const pk = options.publicKey || options;
  const cred = await navigator.credentials.get({ publicKey: {
    ...pk, challenge: b64u.dec(pk.challenge),
    allowCredentials: (pk.allowCredentials || []).map((c) => ({ ...c, id: b64u.dec(c.id) })) } });
  const r = cred.response;
  return { id: cred.id, rawId: b64u.enc(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
    response: { clientDataJSON: b64u.enc(r.clientDataJSON), authenticatorData: b64u.enc(r.authenticatorData), signature: b64u.enc(r.signature),
      userHandle: r.userHandle ? b64u.enc(r.userHandle) : undefined } };
}

// ── who is signed in, and the brand ─────────────────────────────────
function showSignin() {
  me = null;
  $('#app').hidden = true;
  $('#signin').hidden = false;
  document.title = 'Not signed in';
}
$('#reload').addEventListener('click', () => location.reload());

function title(tab) {
  const page = TITLES[tab] || 'Nodes';
  document.title = brand.display_name ? `${page} · ${brand.display_name}` : page;
}

async function loadBrand() {
  try { brand = await api('GET', '/brand.json'); } catch (_) { brand = { display_name: '', logo: false }; }
  $('#brandname').textContent = brand.display_name;
  $('#brandname').hidden = !brand.display_name;
  const img = $('#brandlogo');
  if (brand.logo) img.src = `/brand/logo?${Date.now()}`; else img.removeAttribute('src');
  img.hidden = !brand.logo;
  $('#brand').hidden = !brand.display_name && !brand.logo;     // nothing set: no slot at all, and the bar closes up
}

async function signedIn(data) {
  me = data;
  $('#signin').hidden = true;
  $('#app').hidden = false;
  $('#whoami').textContent = `${me.name || me.username} (${me.role})`;
  $('#signout').href = me.sign_out;
  for (const node of document.querySelectorAll('[data-need]')) node.hidden = !may(node.dataset.need);
  await show(location.hash.startsWith('#tab=') ? location.hash.slice(5) : 'nodes');
}

// ── tabs ────────────────────────────────────────────────────────────
const loaders = {};

async function show(tab) {
  if (!loaders[tab] || (tab === 'audit' && !may('audit'))) tab = 'nodes';
  title(tab);
  for (const b of document.querySelectorAll('.tab')) b.classList.toggle('on', b.dataset.tab === tab);
  for (const s of document.querySelectorAll('.tab-body')) s.hidden = s.id !== `tab-${tab}`;
  history.replaceState(null, '', `#tab=${tab}`);
  say($('#banner'), '');
  try { await loaders[tab](); } catch (err) { if (err.status !== 401) say($('#banner'), err.message); }
}
for (const b of document.querySelectorAll('.tab')) b.addEventListener('click', () => show(b.dataset.tab));

// ── plans: make one, review it, apply it ────────────────────────────
async function plan(kind, params) {
  try {
    const p = await api('POST', '/api/plans', { kind, params });
    await show('plans');
    review(p);
  } catch (err) { say($('#banner'), err.message); }
}

function diffText(changes) {
  const lines = [];
  for (const c of changes) {
    lines.push(`${c.object}${c.before === null ? '  (new)' : c.after === null ? '  (removed)' : ''}`);
    const keys = [...new Set([...Object.keys(c.before || {}), ...Object.keys(c.after || {})])];
    for (const k of keys) {
      const b = c.before && k in c.before ? c.before[k] : undefined;
      const a = c.after && k in c.after ? c.after[k] : undefined;
      if (b === a) lines.push(`    ${k}: ${a}`);
      else {
        if (b !== undefined) lines.push(`-   ${k}: ${b}`);
        if (a !== undefined) lines.push(`+   ${k}: ${a}`);
      }
    }
  }
  return lines.join('\n');
}

function review(p) {
  reviewing = p;
  $('#review').hidden = false;
  $('#reviewtitle').textContent = `#${p.id} ${p.summary}`;
  const pre = $('#diff');
  pre.replaceChildren(...diffText(p.changes).split('\n').map((line) =>
    el('span', { class: line.startsWith('+') ? 'add' : line.startsWith('-') ? 'del' : '' }, `${line}\n`)));
  $('#applyform').hidden = p.state !== 'planned';
  $('#applycode').value = '';
  say($('#applymsg'), p.state === 'planned' ? '' : `This plan is ${p.state}.`, p.state === 'applied');
  $('#shown').hidden = true;
  if (p.state === 'planned') $('#applycode').focus();
}

async function applyWith(confirmation) {
  try {
    const done = await api('POST', `/api/plans/${reviewing.id}/apply`, confirmation);
    review(done.plan);
    if (done.shown_once.token) {
      $('#shownvalue').textContent = done.shown_once.token;
      $('#shown').hidden = false;
    }
    if (done.plan.kind === 'brand-change') await loadBrand();
    await loadPlans(false);
  } catch (err) {
    say($('#applymsg'), err.message);
    if (err.status === 409) await loadPlans(false);
  } finally { $('#applycode').value = ''; }
}

$('#applyform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  applyWith({ method: 'totp', code: $('#applycode').value.trim() });
});

$('#applykey').addEventListener('click', async () => {
  try {
    const options = await api('POST', '/api/reconfirm/webauthn', {});
    await applyWith({ method: 'webauthn', credential: await touchKey(options) });
  } catch (err) { say($('#applymsg'), err.message); }
});

$('#discard').addEventListener('click', async () => {
  try { review(await api('POST', `/api/plans/${reviewing.id}/discard`, {})); await loadPlans(false); } catch (err) { say($('#applymsg'), err.message); }
});

$('#copyshown').addEventListener('click', () => navigator.clipboard && navigator.clipboard.writeText($('#shownvalue').textContent));

async function loadPlans(hideReview = true) {
  const data = await api('GET', '/api/plans');
  if (hideReview && (!reviewing || reviewing.state !== 'planned')) $('#review').hidden = true;
  const waiting = data.plans.filter((p) => p.state === 'planned').length;
  $('#planbadge').hidden = !waiting;
  $('#planbadge').textContent = String(waiting);
  fill($('#plans'), data.plans.map((p) => [String(p.id), p.summary, p.state, when(p.created_at), p.created_by,
    p.decided_at ? `${when(p.decided_at)} by ${p.decided_by}` : '',
    el('button', { class: 'btn sm', onclick: () => review(p) }, p.state === 'planned' ? 'Review' : 'View')]));
}
loaders.plans = () => loadPlans();

// ── the other tabs ──────────────────────────────────────────────────
function card(label, value, cls = '') {
  return el('div', { class: `card stat ${cls}` }, el('span', { class: 'muted small' }, label), el('b', {}, value));
}

loaders.nodes = async () => {
  const o = await api('GET', '/api/overview');
  $('#ovcards').replaceChildren(
    card('Signing key (Ed25519 + ML-DSA-87)', `${o.fingerprint.slice(0, 16)}…`),
    card('TLS certificate SHA-256', o.tls ? `${o.tls.sha256_colons.slice(0, 23)}…` : 'none'),
    card('Nodes', String(o.nodes.length)),
    card('Last pull', when(o.last_pull)),
    card('Last backup', when(o.last_backup)),
    card('Resources', String(o.resources)),
    card('Plans waiting', String(o.plans_waiting)),
    card('Audit chain', o.audit.ok ? `${o.audit.entries} entries verify` : `BROKEN at ${o.audit.first_bad}`, o.audit.ok ? '' : 'bad'));
  fill($('#nodes'), o.nodes.map((n) => [n.name, n.kind, n.state, `${n.applied_serial} / ${n.bundle_serial}`, when(n.last_pull),
    n.last_report ? n.last_report.reason.split('\n')[0] : '',
    may('change') ? el('button', { class: 'btn sm danger', onclick: () => plan('node-remove', { name: n.name }) }, 'Remove…') : '']));
  fill($('#bundles'), o.bundles.map((b) => [b.node, String(b.serial), when(b.created_at), b.created_by, `${b.bytes} bytes`]));
};

loaders.tokens = async () => {
  const data = await api('GET', '/api/tokens');
  fill($('#tokens'), data.tokens.map((t) => [t.name, t.kind + (t.replace ? ' (re-enrol)' : ''), t.state, when(t.created_at), t.created_by, when(t.expires_at)]));
};
$('#tokenform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target;
  plan('token-new', { name: f.elements.name.value, kind: f.kind.value, replace: f.replace.checked });
});

loaders.resources = async () => {
  const data = await api('GET', '/api/resources');
  fill($('#resources'), data.resources.map((r) => {
    const http = r.protocol === 'http' || r.protocol === 'https';
    const acts = el('span', { class: 'row' });
    if (may('change')) {
      if (http) {
        acts.append(r.waf === 'block'
          ? el('button', { class: 'btn sm', onclick: () => { const d = Number(prompt('Detect (log only) for how many days, 1 to 14?', '7')); if (d) plan('resource-change', { name: r.name, waf_mode: 'detect', detect_days: d }); } }, 'Detect…')
          : el('button', { class: 'btn sm', onclick: () => plan('resource-change', { name: r.name, waf_mode: 'block' }) }, 'Block'));
        acts.append(el('button', { class: 'btn sm', onclick: () => plan('resource-change', { name: r.name, login: r.login === 'none' ? 'authelia' : 'none' }) },
          r.login === 'none' ? 'Login: Authelia' : 'Login: none'));
      }
      acts.append(el('button', { class: 'btn sm', onclick: () => {
        const ex = prompt(`The exit ${r.name} is served from (empty for none)`, r.exit === '(none)' ? '' : r.exit);
        if (ex !== null) plan('resource-exit', { name: r.name, exit: ex.trim() });
      } }, 'Exit…'));
      acts.append(el('button', { class: 'btn sm', onclick: () => tuneResource(r) }, 'Tune…'));
      acts.append(el('button', { class: 'btn sm danger', onclick: () => plan('resource-remove', { name: r.name }) }, 'Remove…'));
    }
    acts.prepend(el('button', { class: 'btn sm', onclick: () => openRules(r.name) }, 'Rules…'));
    return [r.name, r.domain + (r.port ? ` port ${r.port}` : ''), r.protocol, r.exit + (r.standby !== '(none)' ? `, standby ${r.standby}` : ''),
      r.waf + (r['detect until'] ? ` until ${r['detect until']}` : ''), r.login, r.access, acts];
  }));
};
$('#resourceform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const params = { name: f.elements.name.value, domain: f.domain.value, protocol: f.protocol.value };
  if (f.port.value.trim()) params.port = Number(f.port.value);
  plan('resource-add', params);
});

// How a resource is balanced, rate limited and how hard its WAF looks: one prompt each, empty to leave it as it is.
function tuneResource(r) {
  const params = { name: r.name };
  const bal = prompt('Balancing across its targets: round_robin, least_conn or ip_hash (empty: leave it)', r.balance || '');
  if (bal === null) return;
  if (bal.trim()) params.balance = bal.trim();
  if (r.protocol === 'http' || r.protocol === 'https') {
    const rate = prompt('Requests a second (or a minute) from one address, as 20r/s or 300r/m (empty: leave it)', r['rate limit'] || '');
    if (rate === null) return;
    if (rate.trim()) params.rate_limit = rate.trim();
    const p = prompt('WAF paranoia level, 1 to 4 (empty: leave it)', String(r.paranoia || ''));
    if (p === null) return;
    if (p.trim()) params.paranoia = Number(p);
    const ex = prompt('CRS rule ids the WAF leaves out for it, separated by commas (empty: none)', (r['WAF exclusions'] || []).join(', '));
    if (ex === null) return;
    params.exclusions = splitList(ex).map(Number);
  }
  plan('resource-change', params);
}

// ── a resource's access rules: a draft, planned whole ───────────────
const RULES = { name: null, draft: [], editing: null };
const splitList = (text) => String(text || '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
const MATCH_FIELDS = ['source', 'country', 'asn', 'methods', 'hosts', 'days', 'users'];
const ACTIONS = { allow: 'allow', 'allow-no-login': 'allow, no sign-in', 'require-group': 'allow groups after sign-in', deny: 'deny' };

function ruleWhen(m) {
  const parts = [];
  for (const [k, label] of [['country', 'country'], ['asn', 'network'], ['path', 'path from'], ['path_exact', 'path'], ['path_regex', 'path ~'],
    ['methods', 'method'], ['hosts', 'host'], ['days', 'on'], ['hours', 'at'], ['users', 'user'], ['groups', 'group'], ['crowdsec', 'CrowdSec']]) {
    const v = m[k];
    if (v !== undefined && v !== '' && !(Array.isArray(v) && !v.length)) parts.push(`${label} ${Array.isArray(v) ? v.join(', ') : v}`);
  }
  return parts.join('; ') || 'always';
}

function drawRules() {
  const editable = may('change');
  fill($('#rules'), RULES.draft.map((r, i) => {
    const m = r.match || {};
    const acts = el('span', { class: 'row' });
    if (editable) {
      const move = (to) => { if (to < 0 || to >= RULES.draft.length) return; const [x] = RULES.draft.splice(i, 1); RULES.draft.splice(to, 0, x); drawRules(); };
      acts.append(el('button', { class: 'btn sm ghost', onclick: () => move(i - 1) }, 'Up'), el('button', { class: 'btn sm ghost', onclick: () => move(i + 1) }, 'Down'),
        el('button', { class: 'btn sm ghost', onclick: () => editRule(i) }, 'Edit'),
        el('button', { class: 'btn sm ghost danger', onclick: () => { RULES.draft.splice(i, 1); drawRules(); } }, 'Remove'));
    }
    const then = (ACTIONS[r.action] || r.action) + (r.close ? ' (close)' : '') + (r.groups ? `: ${r.groups.join(', ')}` : '');
    const from = (m.source || []).includes('any') ? 'anyone (public to everyone)' : (m.source || []).join(', ');
    return [String(i + 1), then, from, ruleWhen(m), r.comment || '', acts];
  }));
  const tbody = $('#rules tbody');
  tbody.append(el('tr', {}, el('td', {}, ''), el('td', {}, 'deny'), el('td', {}, 'everyone else'), el('td', { colspan: '3', class: 'muted' }, 'when no rule above matches')));
}

function editRule(i) {
  RULES.editing = i;
  const f = $('#ruleform');
  f.reset();
  $('#ruleformtitle').textContent = i === null ? 'Add a rule' : `Change rule ${i + 1}`;
  if (i === null) return;
  const r = RULES.draft[i];
  const m = r.match || {};
  f.elements.action.value = r.action;
  f.elements.close.checked = !!r.close;
  for (const k of MATCH_FIELDS) f.elements[k].value = (m[k] || []).join(', ');
  for (const k of ['path', 'path_exact', 'path_regex', 'hours']) f.elements[k].value = m[k] || '';
  f.elements.mgroups.value = (m.groups || []).join(', ');
  f.elements.groups.value = (r.groups || []).join(', ');
  f.elements.comment.value = r.comment || '';
  f.scrollIntoView({ block: 'nearest' });
}

$('#ruleform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const match = {};
  for (const k of MATCH_FIELDS) { const v = splitList(f[k].value); if (v.length) match[k] = k === 'asn' ? v.map(Number) : k === 'country' ? v.map((c) => c.toUpperCase()) : v; }
  for (const k of ['path', 'path_exact', 'path_regex', 'hours']) if (f[k].value.trim()) match[k] = f[k].value.trim();
  if (splitList(f.mgroups.value).length) match.groups = splitList(f.mgroups.value);
  const rule = { action: f.action.value, match };
  if (f.close.checked) rule.close = true;
  if (splitList(f.groups.value).length) rule.groups = splitList(f.groups.value);
  if (f.comment.value.trim()) rule.comment = f.comment.value.trim();
  if (RULES.editing === null) RULES.draft.push(rule); else RULES.draft[RULES.editing] = rule;
  editRule(null);
  drawRules();
});
$('#rulecancel').addEventListener('click', () => editRule(null));
$('#ruleclose').addEventListener('click', () => { $('#ruleeditor').hidden = true; RULES.name = null; });
$('#ruleplan').addEventListener('click', () => plan('rules-set', { resource: RULES.name, rules: RULES.draft }));

async function openRules(name) {
  const data = await api('GET', `/api/rules/${encodeURIComponent(name)}`);
  RULES.name = name;
  RULES.draft = data.rules.map((r) => JSON.parse(JSON.stringify(r)));
  $('#ruletitle').textContent = `Access rules of ${name} (${data.kind})`;
  $('#ruleaccess').textContent = `As planned now: ${data.access}. Lists: ${data.lists.map((l) => `@${l}`).join(', ') || 'none yet'}.`;
  $('#rulefindings').replaceChildren(...data.findings.map((x) => el('li', { class: x.level }, x.text)));
  editRule(null);
  drawRules();
  $('#ruleeditor').hidden = false;
  $('#ruleeditor').scrollIntoView({ block: 'start' });
}

// ── rule lists ──────────────────────────────────────────────────────
loaders.lists = async () => {
  const data = await api('GET', '/api/lists');
  fill($('#lists'), data.lists.map((l) => [l.name, l.entries.join(', ') || 'empty: matches nobody', l.comment, l.used_by.join(', ') || 'nothing',
    `${when(l.updated_at)} by ${l.updated_by || ''}`,
    may('change') ? el('span', { class: 'row' },
      el('button', { class: 'btn sm', onclick: () => { const f = $('#listform'); f.elements.name.value = l.name; f.entries.value = l.entries.join('\n'); f.comment.value = l.comment; f.scrollIntoView(); } }, 'Change…'),
      el('button', { class: 'btn sm danger', onclick: () => plan('list-remove', { name: l.name }) }, 'Remove…')) : '']));
};
$('#listform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target;
  plan('list-set', { name: f.elements.name.value, entries: splitList(f.entries.value), comment: f.comment.value });
});

const targetText = (t) => `${t.address.includes(':') ? `[${t.address}]` : t.address}:${t.port}/${t.proto}`;

loaders.sites = async () => {
  const data = await api('GET', '/api/sites');
  fill($('#sites'), data.sites.map((s) => {
    const acts = el('span', { class: 'row' });
    if (may('change') && s.state !== 'retired') {
      acts.append(el('button', { class: 'btn sm', onclick: () => {
        const a = prompt(`The targets ${s.name} allows, as address:port or address:port/udp, separated by commas`, s.allowed.join(', '));
        if (a !== null) plan('site-allow', { name: s.name, allowed: a });
      } }, 'Allows…'));
      acts.append(el('button', { class: 'btn sm danger', onclick: () => plan('site-retire', { name: s.name }) }, 'Retire…'));
    }
    const state = s.state + (s.node && s.node.last_report && !s.node.last_report.ok ? ' (last bundle failed)' : '');
    return [s.name, state, s.host || '', s.address || '', s.exits.join(', ') || 'none', String(s.targets.length),
      s.allowed.join(', ') || 'nothing yet', acts];
  }));
  fill($('#targets'), data.targets.map((t) => [t.resource, t.site, targetText(t), t.listen_port ? String(t.listen_port) : '',
    t.exits.join(', ') || 'none yet',
    may('change') ? el('button', { class: 'btn sm danger', onclick: () => plan('target-remove', { resource: t.resource, site: t.site, address: t.address, port: t.port }) }, 'Remove…') : '']));
};
$('#siteform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target;
  plan('site-add', { name: f.elements.name.value, host: f.host.value, allowed: f.allowed.value });
});
$('#targetform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const params = { resource: f.resource.value, site: f.site.value, address: f.address.value.trim(), port: Number(f.port.value) };
  if (f.weight.value.trim()) params.weight = Number(f.weight.value);
  if (f.backup.checked) params.backup = true;
  plan('target-add', params);
});

loaders.network = async () => {
  const n = await api('GET', '/api/net');
  const dl = $('#netinfo');
  dl.replaceChildren();
  if (!n.network) {
    dl.append(el('dt', {}, 'State'), el('dd', {}, 'Not made yet: it is made when the first node enrols.'));
  } else {
    for (const [k, v] of [['Range', n.network.range], ['Interface', n.network.iface], ['Port (UDP)', String(n.network.port)]]) dl.append(el('dt', {}, k), el('dd', {}, v));
  }
  fill($('#netmembers'), n.members.map((m) => [m.name, m.kind, m.address, m.endpoint || (m.kind === 'exit' ? 'none: sites cannot call it' : 'calls out'),
    m.peers.join(', ') || 'none', m.seal_key ? 'yes' : 'no: enrol it again', m.node ? `${m.node.applied} / ${m.node.made}` : '',
    m.kind === 'exit' && may('change') ? el('button', { class: 'btn sm', onclick: () => {
      const ep = prompt(`The public address sites call ${m.name} at, as address or address:port`, m.endpoint || '');
      if (ep) plan('exit-endpoint', { name: m.name, endpoint: ep });
    } }, 'Endpoint…') : '']));
  fill($('#netpairs'), n.pairs.map((p) => [p.ends.join(' and '), p.psk ? (p.renew ? 'yes, renewal asked' : 'yes') : `none: ${p.why}`,
    p.gen ? String(p.gen) : '', when(p.made_at)]));
};
$('#netrenew').addEventListener('click', () => plan('net-renew', {}));

async function loadAudit(more = false) {
  const data = await api('GET', `/api/audit?limit=100${more && auditBefore ? `&before=${auditBefore}` : ''}`);
  $('#chain').textContent = data.chain.ok ? `The hash chain verifies: ${data.chain.entries} entries.` : `The hash chain is BROKEN at entry ${data.chain.first_bad}.`;
  $('#chain').className = data.chain.ok ? 'msg good' : 'msg bad';
  const rows = data.entries.map((a) => [String(a.id), when(a.ts), a.actor, a.action, a.subject || '', a.outcome,
    Object.entries(a.detail).map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' ')]);
  if (more) {
    const tbody = $('#audit tbody');
    for (const cells of rows) tbody.append(el('tr', {}, ...cells.map((c) => el('td', {}, c))));
  } else fill($('#audit'), rows);
  auditBefore = data.entries.length ? data.entries[data.entries.length - 1].id : null;
  $('#auditmore').hidden = data.entries.length < 100;
}
loaders.audit = () => loadAudit(false);
$('#auditmore').addEventListener('click', () => loadAudit(true));

function readB64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).split(',')[1] || '');
    r.onerror = () => reject(new Error('the file could not be read'));
    r.readAsDataURL(file);
  });
}

loaders.settings = async () => {
  const s = await api('GET', '/api/settings');
  $('#brandform').elements.display_name.value = s.brand.display_name;
  $('#acmeform').elements.email.value = (s.acme && s.acme.email) || '';
  $('#acmeform').elements.directory.value = (s.acme && s.acme.directory) || '';
  fill($('#rolemap'), Object.entries(s.role_groups).map(([g, r]) => [g, r]));
  $('#signinurl').textContent = s.url ? `This page and its sign-in portal: ${s.url}` : 'No domain is set: the sign-in portal is not configured.';
  const dl = $('#certinfo');
  dl.replaceChildren();
  if (s.tls) {
    for (const [k, v] of [['SHA-256', s.tls.sha256_colons], ['Key', s.tls.algorithm], ['Names', s.tls.names.join(', ')],
      ['Self-signed', s.tls.self_signed ? 'yes' : 'no'], ['Good until', when(s.tls.not_after)]]) dl.append(el('dt', {}, k), el('dd', {}, v));
  }
};
$('#brandform').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const params = { display_name: f.elements.display_name.value };
  try {
    if (f.nologo.checked) params.logo = ''; else if (f.logo.files[0]) params.logo = await readB64(f.logo.files[0]);
    if (f.nofavicon.checked) params.favicon = ''; else if (f.favicon.files[0]) params.favicon = await readB64(f.favicon.files[0]);
  } catch (err) { say($('#banner'), err.message); return; }
  plan('brand-change', params);
});

$('#acmeform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  plan('acme-set', { email: f.email.value.trim(), directory: f.directory.value.trim() });
});

loaders.crypto = async () => {
  const data = await api('GET', '/api/crypto');
  const s = data.summary;
  $('#cryptosum').textContent = `${s.pq} post-quantum, ${s.hybrid} hybrid, ${s.classical_no_pq} classical with no post-quantum option, `
    + `${s.classical_exception} classical by exception, ${s.needs_action} to do.`;
  fill($('#crypto'), data.rows.map((r) => [r.area, r.item, r.mechanism, el('span', { class: `status ${r.status}` }, r.status),
    r.detail + (r.action ? ` To do: ${r.action}` : '')]));
};

// ── start ───────────────────────────────────────────────────────────
(async () => {
  await loadBrand();
  try { await signedIn(await api('GET', '/api/whoami')); } catch (_) { showSignin(); }
})();
