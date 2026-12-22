// The edge controller's page. No build step and nothing from another site: this file, shell.js (the frame and its helpers:
// $, el, say, fill, pill, icon, Shell), edge.html, shell.css and edge.css. Every value from
// the server goes into the page as text (textContent), never as HTML. Who is signed in is the sign-in portal's business: the
// proxy in front of this page asks it about every request. Every change is a plan: made here, reviewed as a diff, applied only
// once the person confirms it is them again with their second factor (a code or a security key, checked by the portal's service).
'use strict';

let me = null;
let signedOut = false;          // after the idle sign-out: nothing more is asked of the controller until a reload
let reviewing = null;
let auditBefore = null;
let brand = { display_name: '', logo: false };
// The page title of each section: the header and the browser tab show it.
const TITLES = { nodes: 'Overview', plans: 'Changes', resources: 'Resources', domains: 'Domains', workers: 'Edge functions', policy: 'Policy & defaults',
  devices: 'Devices', lists: 'Access lists', exits: 'Exits', sites: 'Sites', setup: 'Add a host', network: 'Edge network', relays: 'Relays',
  tokens: 'Enrolment tokens', monitor: 'Alerts & traffic', visitors: 'Visitors & bans', settings: 'Settings', audit: 'Audit log', crypto: 'Crypto' };
// What each role may do, in words (the account menu).
const ROLE_WORDS = { viewer: 'Viewer: can look but not change', operator: 'Operator: can view and make changes',
  admin: 'Admin: can change everything, settings too' };

// ── talking to the controller ───────────────────────────────────────
async function api(method, path, body) {
  if (signedOut) throw Object.assign(new Error('signed out'), { status: 401 });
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

const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : 'never');
const may = (perm) => !!me && me.permissions.includes(perm);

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
function showSignin(why) {
  me = null;
  Shell.idle.stop();
  for (const dialog of $$('dialog[open]')) dialog.close();
  clearShown();
  $('#app').hidden = true;
  $('#signin').hidden = false;
  if (why && why.status === 403) {          // signed in at the portal, but in no group that has a role here
    $('#signintitle').textContent = 'No access';
    $('#signinmsg').textContent = 'Your account has no role here. Ask an admin to add it to a group that has one, then reload.';
    document.title = 'No access';
  } else document.title = 'Not signed in';
}
$('#reload').addEventListener('click', () => location.reload());

// ── the sign-out after a spell without input (Shell.idle) ───────────
// The warning is a popover where the browser has them, so it shows above an open dialog too.
const popover = (node, open) => {
  try {
    if (open && typeof node.showPopover === 'function' && !node.matches(':popover-open')) node.showPopover();
    if (!open && typeof node.hidePopover === 'function' && node.matches(':popover-open')) node.hidePopover();
  } catch (_) { /* no popovers: the hidden attribute alone */ }
};
function idleWarn(seconds) {
  $('#idletext').textContent = `No input for a while: signing out in ${seconds} s.`;
  $('#idlewarn').hidden = false;
  popover($('#idlewarn'), true);
}
function idleClear() {
  $('#idlewarn').hidden = true;
  popover($('#idlewarn'), false);
}
$('#idlestay').addEventListener('click', () => Shell.idle.mark());

// End the session at the sign-in service (unless another tab already did, and maybe signed in again since), then drop what the
// page holds: its dialogs, its pages and their data, its route. Only a reload, through the sign-in, brings it back.
async function idleSignOut(reason) {
  if (signedOut) return;
  const minutes = Math.round(Shell.idle.ms / 60000) || (me && me.idle_minutes);
  const url = (me && me.sign_out_api) || '/authelia/api/logout';
  signedOut = true;
  if (reason !== 'elsewhere') {
    Shell.idle.signedOut();
    try {
      await fetch(url, { method: 'POST', credentials: 'same-origin', redirect: 'manual',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: '{}' });
    } catch (_) { /* the sign-in service ends it anyway after its own inactivity limit: no poll keeps it alive now */ }
  }
  showSignin();
  $('#app').replaceChildren();
  if (typeof history !== 'undefined' && typeof history.replaceState === 'function') history.replaceState(null, '', location.pathname || '/');
  $('#signintitle').textContent = 'Signed out';
  $('#signinmsg').textContent = reason === 'elsewhere' ? 'You signed out in another tab. Reload to sign in again.'
    : `Signed out after ${minutes || 'some'} minutes without input. Reload to sign in again.`;
  document.title = 'Signed out';
}

function title(tab) {
  const page = TITLES[tab] || TITLES.nodes;
  document.title = brand.display_name ? `${page} · ${brand.display_name}` : page;
  Shell.title(page);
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
  const who = me.name || me.username;
  $('#whoami').textContent = who;
  $('#whoname').textContent = who;
  $('#whorole').textContent = ROLE_WORDS[me.role] || me.role;
  $('#avatar').textContent = (who || '?').slice(0, 1).toUpperCase();
  $('#signout').href = me.sign_out;
  $('#signout').onclick = () => Shell.idle.signedOut();       // the other tabs drop what they show too
  Shell.gate(may);
  const r = Shell.route.parse(location.hash);
  if (r.mode === 'advanced' || r.mode === 'simple') Shell.mode.set(r.mode);      // a one-shot &mode=… in a link, then kept
  if (!Shell.mode.chosen()) $('#modenote').hidden = false;                   // once: the page now opens in simple mode
  Shell.mode.apply();
  $('#summary').replaceChildren(metric('Hosts', '–', 'nodes', 'network', 'hosts'),
    metric('Resources', '–', 'resources', 'globe', 'services'), metric('Open alerts', '–', 'monitor', 'activity', 'openalerts'),
    metric('Pending changes', '–', 'plans', 'changes', 'waiting'));
  if (HAS_WINDOW) {
    Shell.idle.start(me.idle_minutes || 15, { warn: idleWarn, clear: idleClear, out: idleSignOut });
    refreshStatus();
    Shell.refreshEvery(() => {
      if (!me) return;
      refreshStatus();
      if (['monitor', 'exits'].includes(current) && !$('dialog[open], .tab-body table:focus-within')) {
        return loaders[current](true);
      }
    }, 30000);
  }
  await show(r.tab || 'nodes', { open: r.open, pane: r.pane });
}

// ── pages ───────────────────────────────────────────────────────────
const loaders = Object.create(null);
let current = null;

// A page an account may not open goes to the overview: the audit log needs audit, adding a host needs change.
function allowed(tab) {
  return !!loaders[tab] && !(tab === 'audit' && !may('audit')) && !(tab === 'setup' && !may('change'));
}

async function show(tab, how = {}) {
  if (!allowed(tab)) tab = 'nodes';
  if ($('#editor').open) closeEditor();
  if ($('#queue').open) $('#queue').close();
  current = tab;
  title(tab);
  Shell.nav.select(tab);
  for (const s of document.querySelectorAll('.tab-body')) s.hidden = s.id !== `tab-${tab}`;
  const nav = $(`#tabs .tab[data-tab="${tab}"]`);
  $('#advnote').hidden = !(Shell.mode.get() === 'simple' && hasClass(nav, 'adv'));
  if (Shell.drawer.current) Shell.drawer.close(Shell.drawer.current, { quiet: true });
  Shell.route.set({ tab, open: how.open, pane: how.pane }, !!how.push);
  say($('#banner'), '');
  if (how.push && typeof window !== 'undefined' && typeof window.scrollTo === 'function') window.scrollTo(0, 0);
  try { await loaders[tab](); } catch (err) { if (err.status !== 401) say($('#banner'), err.message); }
}

// Status polling is independent of form loaders so typing survives a refresh.
let statusRequest = 0;
async function refreshStatus() {
  if (!me) return;
  const id = ++statusRequest;
  try {
    const s = await api('GET', '/api/status');
    if (id !== statusRequest) return;
    badge(s.waiting, '#planbadge', '#traycount');
    badge(s.dns, '#dnsbadge');
    badge(s.exits, '#exitbadge');
    badge(s.alerts, '#alertbadge');
    $('#waiting').textContent = s.waiting;
    $('#openalerts').textContent = s.alerts;
    const issues = [], chips = [];
    for (const [tab, count, label] of [['exits', s.exits, 'Unhealthy exits'], ['domains', s.dns, 'DNS issues']]) {
      if (!count) continue;
      const onclick = () => show(tab, {push: true});
      issues.push(el('button', {class:'btn sm danger', onclick}, label + ' · ' + count));
      chips.push(el('button', {class:'chip bad', onclick}, label + ' · ' + count));
    }
    $('#attention').replaceChildren(...issues);
    $('#chips').replaceChildren(...chips);
  } catch (err) {
    if (me && id === statusRequest) $('#chips').textContent = 'Status unavailable';
  }
}

function metric(label, value, tab, pic, id) {
  const onclick = () => {
    if (tab === 'nodes') $('#hostlist').focus();
    else if (tab === 'plans') $('#traybtn').click();
    else show(tab, {push: true});
  };
  return el('button', {class: 'stat', onclick},
    el('span', {class: 'label'}, icon(pic), label), el('b', id ? {id} : {}, value));
}

function updateMode() {
  $('#modenote').hidden = true;
  $('#advnote').hidden = Shell.mode.get() !== 'simple' || !hasClass($('#tabs .tab.on'), 'adv');
}

for (const b of $$('[data-go]')) b.onclick = () => show(b.dataset.go, {push: true});
for (const table of $$('.tab-body table')) table.classList.add('cards');

// Reuse the same form, event handlers and draft in both modes.
let restoreForm;
function edit(title, body) {
  $('#editname').textContent = title;
  $('#editbody').replaceChildren(body);
  say($('#editerror'), '');
  $('#editor').showModal();
  const first = $('input:not([type=hidden]),select,textarea', body);
  if (first) first.focus();
}
function closeEditor() {
  $('#editor').close();
  for (const secret of $$('#editbody input[type=password]')) secret.value = '';
  if (restoreForm) restoreForm();
  restoreForm = null;
  $('#editbody').replaceChildren();
}
$('#editclose').onclick = closeEditor;
$('#editor').addEventListener('cancel', ev => { ev.preventDefault(); closeEditor(); });
for (const b of $$('[data-add]')) b.onclick = async () => {
  const form = $('#' + b.dataset.add);
  const tab = form.closest('.tab-body').id.slice(4);
  if (current !== tab) await show(tab, {push: true});
  if (current !== tab || !may(form.dataset.need) || $('#editor').open) return;
  const anchor = form.previousElementSibling;
  restoreForm = () => anchor.after(form);
  edit(b.textContent, form);
};

function fieldsEditor(title, fields, submit) {
  const form = el('form', {class: 'stack'});
  const inputs = {};
  for (const [name, label, value, options = {}] of fields) {
    const field = options.choices
      ? el('select', {}, ...options.choices.map(([key, text]) => el('option', {value: key}, text)))
      : el('input', options);
    if (field.type === 'checkbox') field.checked = !!value;
    else field.value = value ?? '';
    inputs[name] = field;
    form.append(field.type === 'checkbox' ? el('label', {class:'check'}, field, label) : el('label', {class:'field'}, label, field));
  }
  form.append(el('button', {class:'btn pri'}, 'Review change'));
  form.onsubmit = ev => {
    ev.preventDefault();
    const values = Object.fromEntries(Object.entries(inputs).map(([k, input]) =>
      [k, input.type === 'checkbox' ? input.checked : input.type === 'password' ? input.value : input.value.trim()]));
    submit(values);
  };
  edit(title, form);
  return inputs;
}

$('#traybtn').onclick = async () => {
  const box = $('#pending');
  box.textContent = 'Loading…';
  $('#queue').showModal();
  try {
    const data = await api('GET', '/api/plans?state=planned');
    box.replaceChildren(...data.plans.map(p => el('button', {class:'btn', onclick: () => {
      $('#queue').close();
      review(p, may(data.kinds[p.kind]));
    }}, '#' + p.id + ' · ' + p.summary)));
    if (!data.plans.length) box.textContent = 'No changes waiting for review.';
  } catch (err) { box.textContent = err.message; }
};
$('#queueclose').onclick = () => $('#queue').close();
$('#historybtn').onclick = () => { $('#queue').close(); show('plans', {push: true}); };

let deciding = false;
function busy(value) {
  deciding = value;
  for (const b of $$('#review button')) b.disabled = value;
}
function clearShown() {
  $('#shownvalue').textContent = '';
  $('#shownhelp').textContent = '';
  $('#shown').hidden = true;
  $('#shownqr').hidden = true;
  $('#shownqr').removeAttribute('src');
  $('#showndownload').hidden = true;
  $('#showndownload').removeAttribute('href');
  for (const box of $$('#shownkit, #showndns')) {
    box.hidden = true;
    box.replaceChildren();
  }
}
function closeReview() {
  if (deciding) return;
  clearShown();
  $('#review').close();
  $('#review').hidden = true;
  $('#applycode').value = '';
  if (reviewing.state === 'applied' || current === 'plans') {
    const preserve = (current === 'exits' && reviewing.kind !== 'failover-set') ||
      (current === 'monitor' && reviewing.kind !== 'alerts-set');
    if (current === 'resources' && RULES.name) {
      if (reviewing.changes.some(c => c.object === 'rules:' + RULES.name || c.object === 'resource:' + RULES.name)) {
        $('#ruleeditor').hidden = true;
        RULES.name = null;
      } else if (reviewing.kind === 'pin-set') {
        openRules(RULES.name).catch(err => say($('#banner'), err.message));
      } else if (['login-set', 'acme-set', 'resource-exit'].includes(reviewing.kind)) {
        refreshWebSetup(RULES.name).catch(err => say($('#webstatus'), err.message));
      }
    }
    if (current === 'policy' && reviewing.kind === 'policy-rules-set') {
      $('#policyeditor').hidden = true;
      POLICY.scope = null;
    }
    loaders[current](preserve).catch(err => say($('#banner'), err.message));
  }
}
$('#reviewclose').onclick = closeReview;
$('#review').addEventListener('cancel', ev => {
  ev.preventDefault();
  if ($('#shown').hidden) closeReview();
});
if (HAS_WINDOW) window.addEventListener('beforeunload', ev => {
  if (deciding || !$('#shown').hidden) { ev.preventDefault(); ev.returnValue = true; }
});

Shell.init({mode: updateMode});
Shell.nav.init((tab) => show(tab, { push: true }));
Shell.route.listen((r) => show(r.tab || 'nodes', { open: r.open, pane: r.pane }));
Shell.menu($('#accountbtn'), $('#accountmenu'));

$('#advshow').addEventListener('click', () => { Shell.mode.set('advanced'); $('#advnote').hidden = true; $('#modenote').hidden = true; });
$('#modenoteclose').addEventListener('click', () => { Shell.mode.set(Shell.mode.get()); $('#modenote').hidden = true; });
$('#modenoteadv').addEventListener('click', () => { Shell.mode.set('advanced'); $('#modenote').hidden = true; updateMode(); });
$('#bannerclose').addEventListener('click', () => say($('#banner'), ''));

// ── plans: make one, review it, apply it ────────────────────────────
let planning = false;
async function plan(kind, params) {
  if (planning) return;
  planning = true;
  const editor = $('#editbody').firstElementChild;
  const button = editor && $('#editbody button.pri');
  if (button) button.disabled = true;
  try {
    const p = await api('POST', '/api/plans', { kind, params });
    refreshStatus();
    if (editor !== $('#editbody').firstElementChild || $('dialog[open]:not(#editor)')) {
      toast('Change saved for review in Changes.');
      return;
    }
    if (editor) closeEditor();
    if (kind === 'resource-add') {
      $('#resourceform').reset();
      serviceFields();
    }
    if (kind === 'service-publish') $('#publishform').reset();
    if (kind === 'domain-add') for (const secret of $$('#domainform input[type=password]')) secret.value = '';
    review(p);
  } catch (err) { say($(editor && $('#editor').open ? '#editerror' : '#banner'), err.message); }
  finally { planning = false; if (button) button.disabled = false; }
}

function diffText(changes) {
  const lines = [];
  for (const c of changes) {
    lines.push(`${c.object}${c.before === null ? '  (new)' : c.after === null ? '  (removed)' : ''}`);
    const keys = [...new Set([...Object.keys(c.before || {}), ...Object.keys(c.after || {})])];
    for (const k of keys) {
      const b = c.before && k in c.before ? c.before[k] : undefined;
      const a = c.after && k in c.after ? c.after[k] : undefined;
      if (k === 'code diff' && Array.isArray(a)) {      // a worker's new version: its unified diff, a line each
        lines.push(`    ${k}:`);
        for (const line of a) lines.push(line.startsWith('+') || line.startsWith('-') ? line : `    ${line}`);
        continue;
      }
      if (b === a) lines.push(`    ${k}: ${a}`);
      else {
        if (b !== undefined) lines.push(`-   ${k}: ${b}`);
        if (a !== undefined) lines.push(`+   ${k}: ${a}`);
      }
    }
  }
  return lines.join('\n');
}

function review(p, permitted = true) {
  reviewing = p;
  $('#review').hidden = false;
  if (!$('#review').open) $('#review').showModal();
  $('#review').scrollTop = 0;
  $('#reviewclose').textContent = 'Close';
  $('#reviewhint').hidden = p.state !== 'planned' || !permitted;
  $('#reviewtitle').textContent = `#${p.id} ${p.summary}`;
  const pre = $('#diff');
  pre.replaceChildren(...diffText(p.changes).split('\n').map((line) =>
    el('span', { class: line.startsWith('+') ? 'add' : line.startsWith('-') ? 'del' : '' }, `${line}\n`)));
  // a plan that says in words what it does (easypublish.py) shows those, and its diff folded under them
  const says = p.params && p.params.says;
  $('#says').hidden = !says;
  $('#says').replaceChildren(...(says || []).map((x) => el('li', {}, x)), ...((p.params && p.params.warn) || []).map((x) => el('li', { class: 'warn' }, x)));
  $('#exact').open = !says;
  $('#applyform').hidden = p.state !== 'planned' || !permitted;
  $('#applycode').value = '';
  say($('#applymsg'), p.state === 'planned' ? '' : `This plan is ${p.state}.`, p.state === 'applied');
  clearShown();
  $('#shownhelp').hidden = true;
  if (!$('#applyform').hidden) $('#applycode').focus();
}

async function applyWith(confirmation) {
  if (deciding) return;
  busy(true);
  try {
    if (confirmation.method === 'webauthn') {
      const options = await api('POST', '/api/reconfirm/webauthn', {});
      confirmation.credential = await touchKey(options);
    }
    const done = await api('POST', `/api/plans/${reviewing.id}/apply`, confirmation);
    review(done.plan);
    if (done.plan.kind === 'service-publish') {
      const url = done.plan.params.url;
      $('#applymsg').replaceChildren('Done. It answers at ', url.startsWith('https://') ? el('a', { href: url, target: '_blank', rel: 'noopener' }, url) : url,
        ' once the exits have the change and its certificate, usually within a few minutes.');
    }
    if (done.shown_once.token) {
      $('#shownvalue').textContent = done.shown_once.token;
      $('#shown').hidden = false;
    }
    if (done.shown_once.device) showDevice(done.shown_once.device);
    if (done.shown_once.device_dns) showDns(done.shown_once.device_dns, true);
    if (done.shown_once.site_dns) {
      showSiteDns(done.shown_once.site_dns, $('#showndns'));
      $('#shown').hidden = false;
    }
    if (done.shown_once.kit) showKit(done.shown_once.kit);
    if (done.shown_once.dns_key) {
      $('#shownvalue').textContent = done.shown_once.dns_key.key;
      say($('#shownhelp'), `The key ${done.shown_once.dns_key.name}: give it as the API key (X-API-Key) with the address ${pdnsUrl()}. Only its hash is kept.`, true);
      $('#shownhelp').className = 'muted small';
      $('#shown').hidden = false;
    }
    if (!$('#shown').hidden) {
      $('#reviewclose').textContent = 'I saved it · Close';
      $('#shownvalue').hidden = $('#copyshown').hidden = !$('#shownvalue').textContent;
      $('#shown').scrollIntoView({block:'nearest'});
    }
    if (done.plan.kind === 'brand-change') await loadBrand();
    refreshStatus();
  } catch (err) {
    say($('#applymsg'), err.message);
    if (err.status === 409) refreshStatus();
  } finally { busy(false); $('#applycode').value = ''; }
}

$('#applyform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  applyWith({ method: 'totp', code: $('#applycode').value.trim() });
});

$('#applykey').onclick = () => applyWith({method: 'webauthn'});
$('#discard').onclick = async () => {
  if (deciding) return;
  busy(true);
  try {
    review(await api('POST', `/api/plans/${reviewing.id}/discard`, {}));
    refreshStatus();
  } catch (err) { say($('#applymsg'), err.message); }
  finally { busy(false); }
};

// A device's configuration, shown once: the text, a download, and with a key made here its QR code for the WireGuard app.
function showDevice(d) {
  $('#shownvalue').textContent = d.conf;
  const a = $('#showndownload');
  a.href = `data:text/plain;charset=utf-8,${encodeURIComponent(d.conf)}`;
  a.download = d.filename;
  a.hidden = false;
  if (d.qr_svg) {
    $('#shownqr').src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(d.qr_svg)}`;
    $('#shownqr').hidden = false;
  }
  say($('#shownhelp'), d.private_key_included
    ? 'Scan the QR code with the WireGuard app (add a tunnel, from QR code), or import the file. It holds the device\'s private key: do not send it by email or chat, and delete the file once it is imported.'
    : 'The device keeps its own private key: in its WireGuard app, edit the tunnel it made and add these lines (Address, DNS, and the [Peer]); its PrivateKey line stays as it is.', true);
  $('#shownhelp').className = 'muted small';
  $('#shown').hidden = false;
  if (d.dns) showDns(d.dns, false);
}

// A device's encrypted DNS: the DoH address and the DoT name, a QR code of the first, an Apple profile to download and the lines for
// Android, Windows and Linux. With a token in them they are shown once, as the configuration is.
function showDns(x, alone) {
  const box = $('#showndns');
  const download = (text, name, type) => el('a', { class: 'btn sm', download: name, href: `data:${type};charset=utf-8,${encodeURIComponent(text)}` }, `Download ${name}`);
  const kids = [el('h3', {}, 'Encrypted DNS'),
    el('dl', { class: 'facts' }, el('dt', {}, 'DNS over HTTPS'), el('dd', {}, el('code', {}, x.doh_url)),
      el('dt', {}, 'DNS over TLS'), el('dd', {}, el('code', {}, x.dot_host), ` (port ${x.dot_port})`),
      el('dt', {}, 'Reached'), el('dd', {}, x.published ? 'through the tunnel, and on the exit\'s public address' : 'through the tunnel only'))];
  if (x.qr_svg) kids.push(el('img', { class: 'qr', alt: 'QR code of the DNS over HTTPS address', src: `data:image/svg+xml;charset=utf-8,${encodeURIComponent(x.qr_svg)}` }));
  kids.push(el('span', { class: 'row' }, download(x.mobileconfig, x.mobileconfig_filename, 'application/x-apple-aspen-config'),
    x.ca_pem ? download(x.ca_pem, 'dns-ca.crt', 'application/x-x509-ca-cert') : ''));
  kids.push(el('p', { class: 'muted small' }, 'iPhone, iPad and Mac: open the profile, then Settings, Profile Downloaded, Install. It is not signed: the device says so, and installing it is your confirmation.'
    + (x.ca_pem ? ' It carries the exit\'s own authority, which is limited to this DNS name: on iPhone and iPad, turn it on under General, About, Certificate Trust Settings.' : '')));
  for (const [title, text] of [['Android', x.android], ['Windows 11', x.windows], ['Linux (systemd-resolved)', x.linux]]) {
    kids.push(el('h4', {}, title), el('pre', {}, text));
  }
  if (x.token_included) kids.push(el('p', { class: 'muted small' }, 'These hold the device\'s token: it is shown only now and kept here as a hash only. Anyone with it can ask this DNS.'));
  box.replaceChildren(...kids);
  box.hidden = false;
  if (alone) {
    $('#shownvalue').textContent = x.doh_url;
    $('#shown').hidden = false;
  }
}

$('#copyshown').addEventListener('click', () => navigator.clipboard && navigator.clipboard.writeText($('#shownvalue').textContent));

async function loadPlans() {
  const data = await api('GET', '/api/plans');
  fill($('#plans'), data.plans.map((p) => [String(p.id), p.summary, pill(p.state), when(p.created_at), p.created_by,
    p.decided_at ? `${when(p.decided_at)} by ${p.decided_by}` : '',
    el('button', { class: 'btn sm', onclick: () => review(p, may(data.kinds[p.kind])) }, p.state === 'planned' ? 'Review' : 'View')]));
}
loaders.plans = () => loadPlans();

// ── the other tabs ──────────────────────────────────────────────────
function card(label, value, cls = '') {
  return el('div', { class: `card stat ${cls}` }, el('span', { class: 'muted small' }, label), el('b', {}, value));
}

function hostDetails(n) {
  const facts = el('dl', {class:'facts'});
  for (const [label, value] of [['Kind', n.kind], ['Enrolled', when(n.enrolled_at)], ['Last pull', when(n.last_pull)],
    ['Bundle applied / made', n.applied_serial + ' / ' + n.bundle_serial], ['Last report', n.last_report?.reason || 'None']]) {
    facts.append(el('dt', {}, label), el('dd', {}, value));
  }
  const body = el('div', {class:'stack'}, facts);
  if (may('change')) body.append(el('button', {class:'btn danger', onclick: () => plan('node-remove', {name:n.name})}, 'Remove host…'));
  edit(n.name, body);
}

loaders.nodes = async () => {
  const o = await api('GET', '/api/overview');
  $('#hosts').textContent = o.nodes.length;
  $('#services').textContent = o.resources;
  $('#start').hidden = !!o.resources;
  $('#auditwarning').hidden = o.audit.ok;
  $('#ovcards').replaceChildren(
    card('Signing key (Ed25519 + ML-DSA-87)', `${o.fingerprint.slice(0, 16)}…`),
    card('TLS certificate SHA-256', o.tls ? `${o.tls.sha256_colons.slice(0, 23)}…` : 'none'),
    card('Last pull', when(o.last_pull)),
    card('Last backup', when(o.last_backup)),
    card('Audit chain', o.audit.ok ? `${o.audit.entries} entries verify` : `BROKEN at ${o.audit.first_bad}`, o.audit.ok ? '' : 'bad'));
  badge(o.plans_waiting, '#planbadge', '#traycount');
  fill($('#nodes'), o.nodes.map((n) => [n.name, n.kind, n.last_report?.ok === false ? pill('Bundle failed', 'bad') : pill(n.state), `${n.applied_serial} / ${n.bundle_serial}`, when(n.last_pull),
    n.last_report ? n.last_report.reason.split('\n')[0] : '',
    el('button', {class:'btn sm', onclick: () => hostDetails(n)}, 'Details')]));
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

let resourceData = null;
loaders.resources = async () => {
  const data = await api('GET', '/api/resources');
  resourceData = data;
  try {
    const doms = await api('GET', '/api/domains');
    const sel = $('#resourceform').elements.zone;
    const was = sel.value;
    sel.replaceChildren(el('option', { value: '' }, 'none'),
      ...doms.domains.filter((d) => d.kind === 'internal').map((d) => el('option', { value: d.name }, d.name)));
    sel.value = was;
  } catch (_) { /* the list of domains is a convenience here */ }
  fill($('#resources'), data.resources.map((r) => {
    const http = r.protocol === 'http' || r.protocol === 'https';
    const acts = el('span', { class: 'row' });
    if (may('change') && r.targets.length < 2) acts.append(el('button', {class:'btn sm', onclick: () => moveTarget(r)}, r.targets.length ? 'Move…' : 'Set target…'));
    acts.append(el('button', {class:'btn sm', onclick: () => openRules(r.name)}, 'Rules…'));
    if (may('change')) {
      acts.append(el('button', {class:'btn sm', onclick: () => openExits(r.name)}, 'Exits…'));
      const more = el('details', {class:'more'}, el('summary', {class:'btn sm'}, 'More'));
      acts.append(more);
      if (http) {
        more.append(r.waf === 'block'
          ? el('button', { class: 'btn sm', onclick: () => fieldsEditor('Log WAF matches · ' + r.name,
            [['days', 'Days in detect mode (no blocking)', 7, {type:'number', min:1, max:14, required:true}]],
            v => plan('resource-change', {name:r.name, waf_mode:'detect', detect_days:Number(v.days)})) }, 'Detect…')
          : el('button', { class: 'btn sm', onclick: () => plan('resource-change', { name: r.name, waf_mode: 'block' }) }, 'Block'));
        more.append(el('button', { class: 'btn sm', onclick: () => plan('resource-change', { name: r.name, login: r.login === 'none' ? 'authelia' : 'none' }) },
          r.login === 'none' ? 'Login: Authelia' : 'Login: none'));
        more.append(el('button', { class: 'btn sm', onclick: () => openPinEditor(r.name, { set: !!r.pin_set, ttl: r.pin_ttl || 43200, label: r.pin_label || '' }) },
          r.pin_set ? 'PIN / password…' : 'Set PIN…'));
        const ident = !!r['identity to targets'];
        more.append(el('button', { class: 'btn sm', title: 'Remote-User, Remote-Groups, Remote-Name and Remote-Email to its targets, from the sign-in',
          onclick: () => plan('resource-change', { name: r.name, forward_identity: !ident }) }, ident ? 'Identity: off' : 'Identity: on'));
      }
      more.append(el('button', { class: 'btn sm', onclick: () => tuneResource(r) }, 'Tune…'));
      more.append(el('button', { class: 'btn sm danger', onclick: () => plan('resource-remove', { name: r.name }) }, 'Remove…'));
    }
    const loginText = r.login === 'pin' ? (r.pin_set ? 'pin (set)' : 'pin (not set)') : r.login;
    const at = (r['internal name'] || r.domain).split(' ')[0];
    const runs = r.targets.map((t) => el('div', {}, el('span', { class: 'nobreak' }, `${r.protocol}://${targetText(t).split('/')[0]}`), el('span', { class: 'muted small' }, ` on ${t.site}`)));
    return [el('span', {}, el('b', { class: 'nobreak' }, http ? el('a', { href: `https://${at}`, target: '_blank', rel: 'noopener' }, at) : at + (r.port ? ` port ${r.port}` : '')),
      el('span', { class: 'muted small' }, ` ${r.name}`)),
      runs.length ? el('span', {}, ...runs) : el('span', { class: 'bad' }, 'nowhere yet'), r.access, exitsText(r),
      r.waf + (r['detect until'] ? ` until ${r['detect until']}` : ''), loginText, acts];
  }));
};
function openPinEditor(name, pin = {}) {
  const hrs = Math.max(1, Math.round((pin.ttl || 43200) / 3600));
  fieldsEditor((pin.set ? 'PIN / password · ' : 'Set PIN / password · ') + name, [
    ['pin', pin.set ? 'New PIN or password (leave blank to keep current)' : 'PIN or password (4–128 characters)', '',
      { type: 'password', autocomplete: 'new-password', minlength: 4, maxlength: 128, required: !pin.set }],
    ['label', 'Prompt note shown to visitors (optional)', pin.label || '', { maxlength: 120 }],
    ['hours', 'Session duration (hours)', hrs, { type: 'number', min: 1, max: 720, required: true }],
    ['enable', 'Require this PIN / password on allow rules', true, { type: 'checkbox' }],
  ], v => {
    const params = { resource: name, label: v.label, ttl: Math.round(Number(v.hours || 12) * 3600), enable: !!v.enable };
    if (v.pin) params.pin = v.pin;
    plan('pin-set', params);
  });
}
function profileFields(form, enabled, hasExistingPin = false) {
  const { profile, profilegroups, profilepin, profilepinlabel } = form.elements;
  profile.disabled = !enabled;
  profile.closest('label').hidden = !enabled;
  profilegroups.required = enabled && profile.value === 'groups';
  profilegroups.closest('label').hidden = !profilegroups.required;
  const isPin = enabled && profile.value === 'pin';
  if (profilepin) {
    profilepin.required = isPin && !hasExistingPin;
    profilepin.closest('label').hidden = !isPin;
  }
  if (profilepinlabel) {
    profilepinlabel.closest('label').hidden = !isPin;
  }
}

function profileParams(form) {
  const { profile, profilegroups, profilepin, profilepinlabel } = form.elements;
  if (profile.disabled || !profile.value) return {};
  if (profile.value === 'groups') return { profile: 'groups', groups: splitList(profilegroups.value) };
  if (profile.value === 'pin') {
    const out = { profile: 'pin' };
    if (profilepin && profilepin.value) out.pin = profilepin.value;
    if (profilepinlabel && profilepinlabel.value.trim()) out.pin_label = profilepinlabel.value.trim();
    return out;
  }
  return { profile: profile.value };
}

function serviceFields() {
  const f = $('#resourceform').elements;
  const stream = ['tcp', 'udp'].includes(f.protocol.value);
  const web = !stream && f.audience.value === 'public';
  profileFields($('#resourceform'), web);
  $('#webhint').hidden = !web;
  f.port.closest('label').hidden = !stream;
  f.port.required = stream;
  f.domain.closest('label').hidden = f.audience.value === 'private';
  f.domain.required = f.audience.value !== 'private';
  f.zone.closest('label').hidden = f.audience.value === 'public';
}
$('#resourceform').addEventListener('change', serviceFields);
if (HAS_WINDOW) serviceFields();

$('#resourceform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const params = { name: f.elements.name.value, protocol: f.protocol.value };
  if (f.domain.required) params.domain = f.domain.value.trim();
  if (f.audience.value !== 'public') params.audience = f.audience.value;
  if (f.port.required) params.port = Number(f.port.value);
  if (f.audience.value !== 'public' && f.zone.value) params.zone = f.zone.value;
  plan('resource-add', {...params, ...profileParams(f)});
});

// ── a resource in one form: a subdomain and where it runs; the rest is worked out by the controller (easypublish.py) ──
const PUB = { data: null };
const WHO_PUBLIC = [['authenticated', 'Anyone who signs in'], ['groups', 'Only some groups, after signing in'], ['pin', 'Anyone with a PIN or password'],
  ['networks', 'Only some addresses, no sign-in'], ['public', 'Everyone, no sign-in'], ['default', 'The defaults (nobody, unless your policy says so)']];
const WHO_STREAM = [['networks', 'Only some addresses'], ['public', 'Everyone'], ['default', 'The defaults (nobody, unless your policy says so)']];
const WHO_PRIVATE = [['devices', 'Every VPN device'], ['people', 'Only some people’s VPN devices'], ['default', 'The defaults (nobody, unless your policy says so)']];
const pubDomain = () => PUB.data.domains.find((d) => d.name === $('#publishform').elements.domain.value)
  || { name: '', private: false, by_hand: true, signin: true, exits: PUB.data.exits, access: 'authenticated' };
const need = (field, on) => { field.closest('label').hidden = !on; field.required = on; };

// The protocol: the one chosen, the one typed in front of the address, or by the port, as the controller works it out.
function pubProtocol(f) {
  if (f.protocol.value) return f.protocol.value;
  const typed = f.target.value.trim().match(/^(https?|tcp|udp):\/\//i);
  if (typed) return typed[1].toLowerCase();
  const port = f.target.value.trim().match(/:(\d+)\/?$/);
  return port ? (PUB.data.https_ports.includes(Number(port[1])) ? 'https' : 'http') : '';
}

function pubShape(domainChanged) {
  if (!PUB.data) return;
  const f = $('#publishform').elements, d = pubDomain(), proto = pubProtocol(f);
  const stream = proto === 'tcp' || proto === 'udp';
  need(f.other, !f.domain.value);
  f.subdomain.required = d.private;
  const who = (d.private ? WHO_PRIVATE : stream ? WHO_STREAM : WHO_PUBLIC).filter(([k]) => d.signin || !['authenticated', 'groups'].includes(k));
  const was = domainChanged ? '' : f.access.value;
  f.access.replaceChildren(...who.map(([k, text]) => el('option', { value: k }, text)));
  f.access.value = [was, d.access, who[0][0]].find((k) => who.some(([w]) => w === k));
  if (domainChanged) f.groups.value = (d.groups || []).join(', ');
  need(f.groups, f.access.value === 'groups');
  need(f.pin, f.access.value === 'pin');
  need(f.networks, f.access.value === 'networks');
  need(f.people, f.access.value === 'people');
  f.port.closest('label').hidden = !stream;
  if (domainChanged) {
    $('#pubexits').replaceChildren(el('legend', {}, 'Exits'), ...PUB.data.exits.map((x) => {
      const box = el('input', { type: 'checkbox', value: x });
      box.checked = d.exits.includes(x);
      return el('label', { class: 'check' }, box, x);
    }));
    PUB.exits = null;
  }
  const exits = PUB.exits || d.exits;
  const site = f.site.value || (PUB.data.sites.length === 1 ? PUB.data.sites[0].name : '');
  const parts = [d.private ? 'its name on the VPN' : d.by_hand ? '' : 'the DNS record', stream ? '' : 'the certificate',
    `the route through ${exits.join(', ') || 'your exits'}${site ? ` to ${site}` : ''}`].filter(Boolean);
  $('#pubauto').textContent = `Set up for you: ${parts.join(', ').replace(/, ([^,]*)$/, parts.length > 1 ? ' and $1' : ', $1')}.`
    + (!d.private && d.by_hand ? ' DNS for this domain is kept elsewhere: the review shows the record to add.' : '')
    + (proto && !stream ? ` The service is reached over ${proto.toUpperCase()}.` : '');
}

async function openPublish(domain) {
  if (current !== 'resources') await show('resources', { push: true });
  if (current !== 'resources' || !may('change') || $('#editor').open) return;
  try { PUB.data = await api('GET', '/api/publish'); }
  catch (err) { say($('#banner'), err.message); return; }
  const form = $('#publishform'), f = form.elements;
  const missing = !PUB.data.exits.length ? 'an exit' : !PUB.data.sites.length ? 'a site' : '';
  if (missing) {
    edit('Add a resource', el('div', { class: 'stack' }, el('p', {}, `Connect ${missing} first: a resource goes from an exit, which visitors reach, to a site, the network it runs on.`),
      el('button', { class: 'btn pri', onclick: () => { closeEditor(); show('setup', { push: true }); } }, 'Add a host')));
    return;
  }
  const was = domain || f.domain.value;
  f.domain.replaceChildren(...PUB.data.domains.map((d) => el('option', { value: d.name }, d.name + (d.private ? ' (VPN only)' : ''))),
    el('option', { value: '' }, 'another domain…'));
  f.domain.value = PUB.data.domains.some((d) => d.name === was) ? was : (PUB.data.domains.find((d) => !d.private) || { name: '' }).name;
  f.site.replaceChildren(el('option', { value: '' }, 'Automatic, from the address'), ...PUB.data.sites.map((s) => el('option', { value: s.name }, s.name + (s.state === 'online' ? '' : ` (${s.state})`))));
  f.site.closest('label').hidden = PUB.data.sites.length < 2;
  $('#pubexits').hidden = PUB.data.exits.length < 2;
  $('#pubknown').replaceChildren(...PUB.data.known.map((x) => el('option', { value: x })));
  $('#pubpeople').replaceChildren(...PUB.data.people.map((x) => el('option', { value: x })));
  $('#pubmore').open = false;
  pubShape(true);
  const anchor = form.previousElementSibling;
  restoreForm = () => anchor.after(form);
  edit('Add a resource', form);
}
for (const b of $$('[data-publish]')) b.onclick = () => openPublish();
$('#publishform').addEventListener('change', (ev) => {
  if (ev.target.type === 'checkbox') PUB.exits = $$('#pubexits input').filter((x) => x.checked).map((x) => x.value);
  pubShape(ev.target.name === 'domain');
});
$('#publishform').addEventListener('input', (ev) => { if (ev.target.name === 'target') pubShape(false); });
$('#publishform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const params = { subdomain: f.subdomain.value.trim(), domain: f.domain.value || f.other.value.trim(), target: f.target.value.trim(), access: f.access.value };
  for (const k of ['protocol', 'site', 'name']) if (f[k].value) params[k] = f[k].value;
  if (f.access.value === 'groups') params.groups = splitList(f.groups.value);
  if (['pin', 'networks', 'people'].includes(f.access.value)) params[f.access.value] = f[f.access.value].value;
  if (!f.port.closest('label').hidden && f.port.value) params.port = Number(f.port.value);
  if (PUB.exits) params.exits = PUB.exits;
  plan('service-publish', params);
});

function moveTarget(r) {
  const t = r.targets[0];
  fieldsEditor((t ? 'Move · ' : 'Set target · ') + r.name, [
    ['target', 'Where it runs now', t ? `${r.protocol}://${targetText(t).split('/')[0]}` : '', { required: true, placeholder: '192.168.1.10:8096' }],
  ], (v) => plan('service-target', { resource: r.name, target: v.target }));
}

// ── a resource's exits: several, each active, standby or drain ─────
const ROLE_TEXT = { active: 'active', standby: 'standby', drain: 'drain', '': 'not on it' };
function exitsText(r) {
  const list = r.exit_list || [];
  if (!list.length) return 'none';
  const inDns = new Set(r.dns_exits || []);
  return list.map((x) => `${x.exit} (${x.role}${inDns.has(x.exit) ? ', in DNS' : ''})`).join(', ') + (r.dns_pinned ? '; DNS pinned' : '');
}
const EXITS = { name: null };
async function openExits(name) {
  const r = (resourceData.resources || []).find((x) => x.name === name);
  if (!r) return;
  EXITS.name = name;
  $('#exiteditor').hidden = true;              // shown again once its rows are this resource's, as they are now
  let health = {};
  try {
    const v = await api('GET', '/api/exits');
    for (const x of v.exits) for (const y of x.resources) health[`${x.name}/${y.resource}`] = y.health;
    health = { ...health, ...Object.fromEntries(v.exits.map((x) => [x.name, x.health])) };
  } catch (_) { /* health is shown when it can be read */ }
  const roles = Object.fromEntries((r.exit_list || []).map((x) => [x.exit, x.role]));
  const order = [...(r.exit_list || []).map((x) => x.exit), ...resourceData.exits.filter((n) => !(n in roles))];
  const inDns = new Set(r.dns_exits || []);
  $('#exittitle').textContent = `Exits of ${name}`;
  fill($('#exitpick'), order.map((n) => {
    const s = el('select', { 'aria-label': `Role of ${n}`, 'data-exit': n }, ...['active', 'standby', 'drain', ''].map((v) => el('option', { value: v }, ROLE_TEXT[v])));
    s.value = roles[n] || '';
    s.disabled = !may('change');
    return [n, s, health[`${n}/${name}`] || (roles[n] ? 'unknown' : health[n] || ''), inDns.has(n) ? 'yes' : 'no'];
  }));
  $('#exitpin').checked = !!r.dns_pinned;
  $('#exitpin').disabled = !may('change');
  $('#exiteditor').hidden = false;
  $('#exiteditor').scrollIntoView({ block: 'nearest' });
}
$('#exitplan').addEventListener('click', () => {
  const exits = [...document.querySelectorAll('#exitpick select')].filter((s) => s.value).map((s) => ({ exit: s.dataset.exit, role: s.value }));
  plan('resource-exit', { name: EXITS.name, exits, dns_pinned: $('#exitpin').checked });
});
$('#exitclose').addEventListener('click', () => { $('#exiteditor').hidden = true; });

// ── exits: health, roles, traffic, drain ───────────────────────────
const bytes = (n) => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; n = Number(n || 0); while (n >= 1000 && i < u.length - 1) { n /= 1000; i += 1; } return `${n.toFixed(i ? 1 : 0)} ${u[i]}`; };
const HEALTH_CLASS = { up: 'good', down: 'bad', degraded: 'bad', unknown: 'muted', drained: 'muted' };
loaders.exits = async (refresh = false) => {
  const v = await api('GET', '/api/exits');
  const bad = v.exits.filter((x) => x.health === 'down' || x.health === 'degraded').length;
  $('#exitbadge').hidden = !bad;
  $('#exitbadge').textContent = String(bad);
  fill($('#exits'), v.exits.map((x) => {
    const rs = x.resources.length ? el('ul', { class: 'plain' }, ...x.resources.map((y) => el('li', {},
      `${y.resource}: ${y.role}, `, el('span', { class: HEALTH_CLASS[y.health] || '' }, y.health + (y.pending ? ` (turning ${y.pending})` : '')),
      y.in_dns ? ', in DNS' : ', not in DNS', y.why ? el('span', { class: 'muted small' }, ` (${y.why})`) : ''))) : 'none';
    const acts = el('span', { class: 'row' });
    if (may('settings')) {
      acts.append(el('button', { class: 'btn sm', onclick: () => openNodePolicy('exit', x.name) }, 'Policy…'));
    }
    if (may('change') && x.resources.length) {
      acts.append(x.drained
        ? el('button', { class: 'btn sm', onclick: () => plan('exit-drain', { exit: x.name, drain: false }) }, 'Undrain…')
        : el('button', { class: 'btn sm', onclick: () => plan('exit-drain', { exit: x.name, drain: true }) }, 'Drain…'));
    }
    const t = x.traffic;
    return [el('span', {}, el('b', {}, x.name), el('span', { class: 'muted small mono' }, x.endpoint ? ` ${x.endpoint}` : '')),
      x.drained ? pill('drained', 'muted') : pill(x.health),
      age(x.heard_at ? x.heard_age : null), x.nameserver ? 'yes' : 'no',
      `${num(t.requests)} requests, ${num(t.denied)} refused, ${bytes(t.bytes_in)} in, ${bytes(t.bytes_out)} out`, rs, acts];
  }));
  if (refresh) return;
  const f = $('#failoverform').elements;
  for (const k of ['ttl', 'heard_seconds', 'down_after', 'up_after', 'probe_every']) f[k].value = v.settings[k];
};
$('#failoverform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  plan('failover-set', Object.fromEntries(['ttl', 'heard_seconds', 'down_after', 'up_after', 'probe_every'].map((k) => [k, Number(f[k].value)])));
});

function tuneResource(r) {
  const http = ['http', 'https'].includes(r.protocol);
  const fields = [
    ['protocol', 'Protocol to targets', r.protocol, {choices: http ? [['https','HTTPS (TLS)'], ['http','HTTP (plain text)']] : [['tcp','TCP'], ['udp','UDP']]}],
    ['balance', 'Load balancing', r.balance || '', {choices: [['','Unchanged'], ['round_robin','Round robin'], ['least_conn','Least connections'], ['ip_hash','IP hash']]}],
  ];
  if (http) fields.push(
    ['rate', 'Requests per address (20r/s or 300r/m)', r['rate limit']],
    ['paranoia', 'WAF paranoia level', r.paranoia, {type:'number', min:1, max:4}],
    ['exclusions', 'Excluded CRS rule IDs, separated by commas', (r['WAF exclusions'] || []).join(', ')]);
  fieldsEditor('Tune · ' + r.name, fields, v => {
    const params = {name:r.name};
    if (v.protocol !== r.protocol) params.protocol = v.protocol;
    if (v.balance) params.balance = v.balance;
    if (v.rate) params.rate_limit = v.rate;
    if (v.paranoia) params.paranoia = Number(v.paranoia);
    if (http) params.exclusions = splitList(v.exclusions).map(Number);
    plan('resource-change', params);
  });
}

// ── a resource's access rules: a draft, planned whole ───────────────
const RULES = { name: null, draft: [], editing: null, pin: null };
const splitList = (text) => String(text || '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
const MATCH_FIELDS = ['source', 'country', 'asn', 'methods', 'hosts', 'days', 'users', 'device', 'user'];
const ACTIONS = { allow: 'allow', 'allow-no-login': 'allow, no sign-in', 'require-group': 'allow groups after sign-in', deny: 'deny' };

function ruleWhen(m) {
  const parts = [];
  for (const [k, label] of [['country', 'country'], ['asn', 'network'], ['path', 'path from'], ['path_exact', 'path'], ['path_regex', 'path ~'],
    ['methods', 'method'], ['hosts', 'host'], ['days', 'on'], ['hours', 'at'], ['users', 'user'], ['groups', 'group'], ['crowdsec', 'CrowdSec'],
    ['device', 'device'], ['user', 'devices of']]) {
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
    const from = (m.source || []).includes('any') ? 'any address' : (m.source || []).join(', ') || (m.device || m.user ? 'remote devices' : '');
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

$('#webprofile').addEventListener('change', ev => {
  profileFields(ev.currentTarget, true, !!(RULES.pin && RULES.pin.set));
  $('button', ev.currentTarget).disabled = !ev.currentTarget.elements.profile.value;
});
$('#webprofile').addEventListener('submit', ev => {
  ev.preventDefault();
  plan('rules-set', {resource: RULES.name, ...profileParams(ev.currentTarget)});
});

async function refreshWebSetup(name) {
  const data = await api('GET', '/api/rules/' + encodeURIComponent(name));
  if (RULES.name === name && !$('#websetup').hidden) await webSetup(data);
}

async function webSetup(data) {
  const form = $('#webprofile');
  form.reset();
  profileFields(form, true, !!(data.pin && data.pin.set));
  $('button', form).disabled = true;
  const box = $('#webstatus');
  box.textContent = 'Loading certificate settings…';
  const settings = await api('GET', '/api/settings');
  if (RULES.name !== data.resource) return;
  const acme = settings.acme || {};
  const authority = acme.directory || 'Let’s Encrypt';
  box.replaceChildren(el('p', {}, 'https://' + data.domain + ' · ' + authority),
    el('p', {class:'muted small'}, 'Point public DNS to your active exits. Allow inbound TCP 80 for HTTP-01 validation and 443 for HTTPS. Exits request and renew certificates automatically. The target protocol stays unchanged.'));
  if (may('settings')) {
    box.append(el('button', {class:'btn sm', onclick: () => fieldsEditor('Let’s Encrypt · all exits', [
      ['email', 'ACME account email for all exits', acme.email || '', {type:'email', maxlength:200}],
      ['directory', 'Certificate authority for all resources', acme.directory || '', {choices: [
        ...(acme.directory ? [[acme.directory, 'Keep ' + acme.directory]] : []), ['', 'Let’s Encrypt (default)']]}]
    ], values => plan('acme-set', values))}, 'Set up Let’s Encrypt…'));
  }
  if (!data.exits.length) box.append(el('p', {}, 'Choose Exits on this resource to enable publishing.'));
  for (const exit of data.exits) {
    const portal = settings.portals[exit] || {};
    const covered = portal.cookie_domain && (data.domain === portal.cookie_domain || data.domain.endsWith('.' + portal.cookie_domain));
    const row = el('div', {class:'row'}, el('span', {}, exit + ' · ' + (portal.portal || 'No sign-in portal') +
      (portal.portal && !covered ? ' (outside this resource’s domain)' : '')));
    if (may('settings')) row.append(el('button', {class:'btn sm', onclick: () => fieldsEditor('Sign-in portal · ' + exit,
      [['portal', 'Portal domain for this exit, e.g. auth.example.org', portal.portal || '', {required:true}]],
      values => plan('login-set', {exit, portal:values.portal}))}, 'Set up portal…'));
    box.append(row);
  }
  if (!settings.login_users) box.append(el('p', {class:'muted small'}, 'No resource users yet. Add them on the controller with login user add.'));
}

async function openRules(name) {
  const data = await api('GET', `/api/rules/${encodeURIComponent(name)}`);
  RULES.name = name;
  RULES.pin = data.pin || { set: false, ttl: 43200, label: '' };
  const layersBox = $('#policylayers');
  const layerItems = [];
  for (const l of (data.policy_layers || [])) {
    layerItems.push(el('div', {}, el('b', {}, l.label + ': '), l.summary));
  }
  for (const b of (data.routing_blocks || [])) {
    layerItems.push(el('div', { class: 'bad' }, 'Routing blocked: ' + b));
  }
  layersBox.hidden = !layerItems.length;
  if (layerItems.length) {
    layersBox.replaceChildren(el('div', { class: 'stack grow' }, el('b', {}, 'Evaluated before these resource rules (any deny drops the request)'), ...layerItems));
  }
  const pinBox = $('#pinbox');
  pinBox.hidden = data.kind !== 'http';
  if (data.kind === 'http') {
    const hrs = Math.max(1, Math.round((RULES.pin.ttl || 43200) / 3600));
    const status = RULES.pin.set
      ? `PIN / password: set (session ${hrs}h${data.login === 'pin' ? ', active' : ', login mode is ' + data.login})`
      : 'PIN / password: not set';
    const kids = [el('span', { class: 'grow' }, status)];
    if (may('change')) {
      kids.push(el('button', { class: 'btn sm', type: 'button', onclick: () => openPinEditor(name, RULES.pin) },
        RULES.pin.set ? 'Change PIN…' : 'Set PIN / password…'));
      if (RULES.pin.set || data.login === 'pin') {
        kids.push(el('button', { class: 'btn sm danger', type: 'button', onclick: () => plan('pin-set', { resource: name, clear: true }) }, 'Clear PIN…'));
      }
    }
    pinBox.replaceChildren(...kids);
  }
  $('#websetup').hidden = data.kind !== 'http' || data.audience !== 'public';
  if (!$('#websetup').hidden) webSetup(data).catch(err => say($('#webstatus'), err.message));
  RULES.draft = data.rules.map((r) => JSON.parse(JSON.stringify(r)));
  $('#ruletitle').textContent = `Access rules of ${name} (${data.kind})`;
  $('#ruleaccess').textContent = `As planned now: ${data.access}. Lists: ${data.lists.map((l) => `@${l}`).join(', ') || 'none yet'}.`;
  $('#rulefindings').replaceChildren(...data.findings.map((x) => el('li', { class: x.level }, x.text)));
  editRule(null);
  drawRules();
  $('#ruleeditor').hidden = false;
  $('#ruleeditor').scrollIntoView({ block: 'start' });
}

// ── policy, resource defaults, node rules and routing permissions ──
const POLICY = { data: null, scope: null, label: '', draft: [], editing: null };
function permSummary(p, kind) {
  if (!p || p.mode !== 'allowlist') return 'All routes (unrestricted)';
  const parts = [];
  if (kind === 'exit' && p.allowed_sites && p.allowed_sites.length) parts.push('sites: ' + p.allowed_sites.join(', '));
  if (kind === 'site' && p.allowed_exits && p.allowed_exits.length) parts.push('exits: ' + p.allowed_exits.join(', '));
  if (p.allowed_resources && p.allowed_resources.length) parts.push('resources: ' + p.allowed_resources.join(', '));
  return parts.length ? 'Restricted · ' + parts.join('; ') : 'Restricted · blocks all routes';
}
function openNodePerms(kind, node, perms) {
  const isExit = kind === 'exit';
  const cur = perms || { mode: 'all', allowed_sites: [], allowed_exits: [], allowed_resources: [] };
  const availSites = (POLICY.data && POLICY.data.site_names || []).join(', ');
  const availExits = (POLICY.data && POLICY.data.exit_names || []).join(', ');
  const availRes = (POLICY.data && POLICY.data.resources || []).join(', ');
  const fields = [
    ['mode', 'Routing mode', cur.mode || 'all', { choices: [['all', 'All routes (unrestricted)'], ['allowlist', 'Restricted allowlist only']] }],
    isExit
      ? ['allowed_sites', `Permitted sites (comma-separated${availSites ? '; available: ' + availSites : ''})`, (cur.allowed_sites || []).join(', ')]
      : ['allowed_exits', `Permitted exits (comma-separated${availExits ? '; available: ' + availExits : ''})`, (cur.allowed_exits || []).join(', ')],
    ['allowed_resources', `Permitted resources (comma-separated${availRes ? '; available: ' + availRes : ''})`, (cur.allowed_resources || []).join(', ')],
  ];
  fieldsEditor((isExit ? 'Entrance / exit routing permissions · ' : 'Site egress permissions · ') + node, fields, v => {
    const params = { node, kind, mode: v.mode, allowed_resources: splitList(v.allowed_resources) };
    if (isExit) params.allowed_sites = splitList(v.allowed_sites);
    else params.allowed_exits = splitList(v.allowed_exits);
    plan('node-permissions-set', params);
  });
}
function drawPolicyRules() {
  const editable = may('settings');
  fill($('#policyrules'), POLICY.draft.map((r, i) => {
    const m = r.match || {};
    const acts = el('span', { class: 'row' });
    if (editable) {
      const move = (to) => { if (to < 0 || to >= POLICY.draft.length) return; const [x] = POLICY.draft.splice(i, 1); POLICY.draft.splice(to, 0, x); drawPolicyRules(); };
      acts.append(el('button', { class: 'btn sm ghost', onclick: () => move(i - 1) }, 'Up'),
        el('button', { class: 'btn sm ghost', onclick: () => move(i + 1) }, 'Down'),
        el('button', { class: 'btn sm ghost', onclick: () => editPolicyRule(i) }, 'Edit'),
        el('button', { class: 'btn sm ghost danger', onclick: () => { POLICY.draft.splice(i, 1); drawPolicyRules(); } }, 'Remove'));
    }
    const then = (ACTIONS[r.action] || r.action) + (r.close ? ' (close)' : '') + (r.groups ? `: ${r.groups.join(', ')}` : '');
    const from = (m.source || []).includes('any') ? 'any address' : (m.source || []).join(', ') || (m.device || m.user ? 'remote devices' : '');
    return [String(i + 1), then, from, ruleWhen(m), r.comment || '', acts];
  }));
  const hasAllow = POLICY.draft.some((r) => r.action !== 'deny');
  const fall = POLICY.scope === 'defaults' ? 'deny (default for new resources)' : (hasAllow ? 'deny (unmatched requests dropped)' : 'pass to next layer');
  $('#policyrules tbody').append(el('tr', {}, el('td', {}, ''), el('td', {}, fall), el('td', { colspan: '4', class: 'muted' }, 'when no rule above matches')));
}
function editPolicyRule(i) {
  POLICY.editing = i;
  const f = $('#policyruleform');
  f.reset();
  $('#policyruleformtitle').textContent = i === null ? 'Add a rule' : `Change rule ${i + 1}`;
  if (i === null) return;
  const r = POLICY.draft[i];
  const m = r.match || {};
  f.elements.action.value = r.action;
  f.elements.close.checked = !!r.close;
  for (const k of MATCH_FIELDS) f.elements[k].value = (m[k] || []).join(', ');
  for (const k of ['path', 'path_exact', 'path_regex', 'hours']) f.elements[k].value = m[k] || '';
  f.elements.mgroups.value = (m.groups || []).join(', ');
  f.elements.groups.value = (r.groups || []).join(', ');
  f.elements.comment.value = r.comment || '';
}
function openPolicyEditor(scope, label, rules) {
  POLICY.scope = scope;
  POLICY.label = label;
  POLICY.draft = (rules || []).map((r) => JSON.parse(JSON.stringify(r)));
  $('#policytitle').textContent = label;
  $('#policyeffect').textContent = scope === 'defaults'
    ? 'Inherited as initial rules when adding a new resource.'
    : 'Evaluated before resource rules. A deny rule blocks matching traffic immediately; adding any allow rule makes this layer default-deny.';
  editPolicyRule(null);
  drawPolicyRules();
  $('#policyeditor').hidden = false;
  $('#policyeditor').scrollIntoView({ block: 'start' });
}
async function openNodePolicy(kind, node) {
  await show('policy', { push: true });
  const data = POLICY.data;
  if (!data) return;
  const rec = (kind === 'exit' ? data.exits : data.sites)[node];
  if (rec) openPolicyEditor(`${kind}:${node}`, `${kind === 'exit' ? 'Entrance / exit node' : 'Site node'} ${node} rules`, rec.rules);
}
$('#policyruleform').addEventListener('submit', (ev) => {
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
  if (POLICY.editing === null) POLICY.draft.push(rule); else POLICY.draft[POLICY.editing] = rule;
  editPolicyRule(null);
  drawPolicyRules();
});
$('#policyrulecancel').addEventListener('click', () => editPolicyRule(null));
$('#policyclose').addEventListener('click', () => { $('#policyeditor').hidden = true; POLICY.scope = null; });
$('#policyplan').addEventListener('click', () => plan('policy-rules-set', { scope: POLICY.scope, rules: POLICY.draft }));
$('#masteredit').addEventListener('click', () => openPolicyEditor('master', 'Master rule-set', (POLICY.data && POLICY.data.master.rules) || []));
$('#defaultrulesedit').addEventListener('click', () => openPolicyEditor('defaults', 'Resource default rules', (POLICY.data && POLICY.data.defaults.rules) || []));
function defaultsFormFields() {
  const f = $('#defaultsform').elements;
  const isGroups = f.profile.value === 'groups';
  f.profile_groups.required = isGroups;
  f.profile_groups.closest('label').hidden = !isGroups;
}
$('#defaultsform').addEventListener('change', defaultsFormFields);
$('#defaultsform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  plan('resource-defaults-set', {
    waf_mode: f.waf_mode.value,
    paranoia: Number(f.paranoia.value) || 1,
    rate_limit: f.rate_limit.value.trim() || '20r/s',
    balance: f.balance.value,
    profile: f.profile.value,
    profile_groups: splitList(f.profile_groups.value),
  });
});
loaders.policy = async () => {
  const data = await api('GET', '/api/policy');
  POLICY.data = data;
  $('#mastersummary').textContent = data.master.summary;
  $('#masterrules').replaceChildren(...(data.master.text || []).map((t, i) => el('li', { class: 'note' }, `${i + 1}. ${t}`)));
  const df = $('#defaultsform').elements;
  const ds = data.defaults.settings;
  df.waf_mode.value = ds.waf_mode;
  df.paranoia.value = String(ds.paranoia);
  df.rate_limit.value = ds.rate_limit;
  df.balance.value = ds.balance;
  df.profile.value = ds.profile || '';
  df.profile_groups.value = (ds.profile_groups || []).join(', ');
  defaultsFormFields();
  $('#defaultssummary').textContent = 'Default access rules: ' + data.defaults.summary;
  fill($('#policyexits'), data.exit_names.map((name) => {
    const rec = data.exits[name];
    const acts = el('span', { class: 'row' });
    if (may('settings')) {
      acts.append(
        el('button', { class: 'btn sm', onclick: () => openPolicyEditor(`exit:${name}`, `Entrance / exit node ${name} rules`, rec.rules) }, 'Rules…'),
        el('button', { class: 'btn sm', onclick: () => openNodePerms('exit', name, rec.permissions) }, 'Permissions…'));
    }
    return [el('b', {}, name), rec.summary, permSummary(rec.permissions, 'exit'), acts];
  }));
  fill($('#policysites'), data.site_names.map((name) => {
    const rec = data.sites[name];
    const acts = el('span', { class: 'row' });
    if (may('settings')) {
      acts.append(
        el('button', { class: 'btn sm', onclick: () => openPolicyEditor(`site:${name}`, `Site node ${name} rules`, rec.rules) }, 'Rules…'),
        el('button', { class: 'btn sm', onclick: () => openNodePerms('site', name, rec.permissions) }, 'Permissions…'));
    }
    return [el('b', {}, name), rec.summary, permSummary(rec.permissions, 'site'), acts];
  }));
};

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

// ── workers: the code, its versions, where it runs, its logs ───────
const WORKERS = { list: [], detail: null };
const lines = (text) => String(text || '').split('\n').map((x) => x.trim()).filter(Boolean);
const pairs = (text) => lines(text).map((x) => { const i = x.indexOf('='); return i < 0 ? [x, ''] : [x.slice(0, i).trim(), x.slice(i + 1)]; });
const MOD_TYPES = { js: 'esm', mjs: 'esm', wasm: 'wasm', json: 'json', txt: 'text' };

loaders.workers = async () => {
  const data = await api('GET', '/api/workers');
  WORKERS.list = data.workers;
  fill($('#workers'), data.workers.map((w) => [w.name, String(w.version), el('code', {}, w.sha256.slice(0, 16)), w.resources.join(', ') || 'nothing',
    w.outbound.join(', ') || 'none', `${when(w.updated_at)} by ${w.updated_by || ''}`,
    el('span', { class: 'row' },
      el('button', { class: 'btn sm', onclick: () => openWorker(w.name) }, 'Versions…'),
      may('settings') ? el('button', { class: 'btn sm', onclick: () => editWorker(w.name) }, 'Change…') : '',
      may('settings') && !w.resources.length ? el('button', { class: 'btn sm danger', onclick: () => plan('worker-remove', { name: w.name }) }, 'Remove…') : '')]));
  const f = $('#attachform');
  f.elements.resource.replaceChildren(...data.resources.map((r) => el('option', { value: r }, r)));
  f.elements.worker.replaceChildren(...data.workers.map((w) => el('option', { value: w.name }, w.name)));
  const atts = [];
  for (const w of data.workers) {
    if (!w.resources.length) continue;
    const d = await api('GET', `/api/workers/${encodeURIComponent(w.name)}`);
    for (const a of d.attachments) atts.push({ ...a, dos: d.definition.durable_objects });
  }
  fill($('#workerattach'), atts.map((a) => [a.resource, `${a.worker}`, a.fail === 'open' ? 'open: the targets answer' : 'closed: a 503 page',
    `${a.timeout_ms} ms, ${a.memory_mb} MiB`, a.exits.join(', ') || 'none yet',
    a.dos.length ? `home ${a.home || 'none'} (epoch ${a.epoch}); last copy ${a.snapshot ? `${when(a.snapshot.taken_at)} from ${a.snapshot.exit}` : 'none yet'}` : 'none',
    may('settings') ? el('button', { class: 'btn sm danger', onclick: () => plan('worker-detach', { resource: a.resource }) }, 'Detach…') : '']));
  fill($('#workerruntime'), Object.entries(data.runtime).map(([x, r]) => [x,
    !r.network ? 'not set up: its compose file has no workers container' : r.runtime ? 'answers' : 'does not answer',
    Object.entries(r.running || {}).map(([res, st]) => `${res}: ${st}`).join(', ') || (r.attached ? 'nothing yet' : 'none attached'),
    (r.waiting || []).join(', ') || '']));
  await loadWorkerLogs();
};

async function openWorker(name) {
  const d = await api('GET', `/api/workers/${encodeURIComponent(name)}`);
  WORKERS.detail = d;
  $('#workerdetail').hidden = false;
  $('#workername').textContent = name;
  fill($('#workerversions'), d.versions.map((v) => [String(v.version), el('code', {}, v.sha256), when(v.created_at), v.created_by, v.plan ? `#${v.plan}` : '',
    el('button', { class: 'btn sm', onclick: () => showVersion(name, v.version) }, 'Code')]));
  await showVersion(name, d.version);
  $('#workerdetail').scrollIntoView();
}

async function showVersion(name, version) {
  const v = await api('GET', `/api/workers/${encodeURIComponent(name)}/versions/${version}`);
  const d = v.definition;
  $('#workercodetitle').textContent = `Version ${version}: main ${d.main}, compatibility date ${d.compatibility_date}`
    + (d.outbound.length ? `, outbound ${d.outbound.join(', ')}` : '') + (d.durable_objects.length ? `, Durable Objects ${d.durable_objects.map((o) => `${o.binding}=${o.class}`).join(', ')}` : '');
  $('#workercode').textContent = d.modules.map((m) => `// ── ${m.name} (${m.type})\n${m.type === 'wasm' ? `(WebAssembly, ${Math.round(m.content.length * 0.75 / 1024)} KiB)` : m.content}`).join('\n\n');
}

async function editWorker(name) {
  const v = (await api('GET', `/api/workers/${encodeURIComponent(name)}`)).definition;
  const f = $('#workerform');
  const main = v.modules.find((m) => m.name === v.main);
  f.elements.name.value = name;
  f.elements.main.value = v.main;
  f.elements.code.value = main ? main.content : '';
  f.elements.date.value = v.compatibility_date;
  f.elements.flags.value = v.compatibility_flags.join(' ');
  f.elements.outbound.value = v.outbound.join('\n');
  f.elements.vars.value = Object.entries(v.vars).map(([k, x]) => `${k}=${x}`).join('\n');
  f.elements.dos.value = v.durable_objects.map((o) => `${o.binding}=${o.class}`).join('\n');
  WORKERS.editing = { name, modules: v.modules.filter((m) => m.name !== v.main) };
  f.scrollIntoView();
}

async function loadWorkerLogs() {
  const f = $('#workerlogform');
  const q = new URLSearchParams();
  if (f.elements.resource.value.trim()) q.set('resource', f.elements.resource.value.trim());
  if (f.elements.exit.value.trim()) q.set('exit', f.elements.exit.value.trim());
  const data = await api('GET', `/api/worker-logs?${q}`);
  fill($('#workerlogs'), data.logs.map((x) => [when(x.at), x.exit, x.resource, x.level, el('code', {}, x.msg)]));
}

$('#workerform').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    const name = f.elements.name.value.trim();
    const modules = [{ name: f.elements.main.value.trim(), type: 'esm', content: f.elements.code.value }];
    const added = new Set(modules.map((m) => m.name));
    for (const file of f.elements.files.files) {
      const type = MOD_TYPES[(file.name.split('.').pop() || '').toLowerCase()];
      if (!type) throw new Error(`${file.name}: a module ends .js, .mjs, .wasm, .json or .txt`);
      modules.push({ name: file.name, type, content: type === 'wasm' ? await readB64(file) : await file.text() });
      added.add(file.name);
    }
    if (f.elements.keepmods.checked && WORKERS.editing && WORKERS.editing.name === name) {
      for (const m of WORKERS.editing.modules) if (!added.has(m.name)) modules.push(m);
    }
    plan('worker-set', { name, definition: {
      main: modules[0].name, modules, compatibility_date: f.elements.date.value.trim(), compatibility_flags: splitList(f.elements.flags.value),
      outbound: lines(f.elements.outbound.value), vars: Object.fromEntries(pairs(f.elements.vars.value)),
      durable_objects: pairs(f.elements.dos.value).map(([binding, cls]) => ({ binding, class: cls.trim() })) } });
  } catch (err) { say($('#banner'), err.message); }
});
$('#attachform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const params = { resource: f.elements.resource.value, worker: f.elements.worker.value, fail: f.elements.fail.value };
  if (f.elements.timeout.value.trim()) params.timeout_ms = Number(f.elements.timeout.value);
  if (f.elements.memory.value.trim()) params.memory_mb = Number(f.elements.memory.value);
  plan('worker-attach', params);
});
$('#workerlogform').addEventListener('submit', (ev) => { ev.preventDefault(); loadWorkerLogs().catch((err) => say($('#banner'), err.message)); });
// ── end of workers ──────────────────────────────────────────────────

const targetText = (t) => `${t.address.includes(':') ? `[${t.address}]` : t.address}:${t.port}/${t.proto}`;

// ── remote devices: per person, added by a plan, revoked by one ─────
function age(seconds) {
  if (seconds === null || seconds === undefined) return 'never';
  if (seconds < 120) return `${seconds} s ago`;
  if (seconds < 7200) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86400)} days ago`;
}

loaders.devices = async () => {
  const data = await api('GET', '/api/devices');
  const sel = $('#deviceform').elements.exit;
  const was = sel.value;
  sel.replaceChildren(...data.exits.map((x) => el('option', { value: x }, x)));
  if (data.exits.includes(was)) sel.value = was;
  const n = data.network;
  $('#devnet').replaceChildren(...(n ? [el('dt', {}, 'Client network'), el('dd', {}, `${n.range}, devices call their exit on UDP port ${n.port}`),
    ...Object.entries(n.exits).flatMap(([x, e]) => [el('dt', {}, `Exit ${x}`), el('dd', {}, `${e.address} on ${e.subnet}: its DNS and its private resources`)])]
    : [el('dt', {}, 'Client network'), el('dd', {}, 'made when the first device is added')]),
    // this page for remote devices: off until turned on, and then for the devices of its admins, operators and viewers only
    el('dt', {}, 'This page from devices'),
    el('dd', {}, data.admin_page ? `on: https://${data.admin_name}/ for the devices of people with a role here, behind the same sign-in` : 'off: reach this page on the network it is published on',
      may('settings') ? el('button', { class: 'btn sm', onclick: () => plan('admin-page-set', { on: !data.admin_page }) }, data.admin_page ? 'Turn off…' : 'Turn on…') : ''));
  const dnsOn = Object.fromEntries(data.dns.exits.map((x) => [x.exit, x.on]));
  fill($('#devdns'), data.dns.exits.map((x) => [x.exit, x.on ? (x.publish ? 'on, and on its public address' : 'on, through the tunnel') : 'off',
    x.on ? x.name : '', x.auth === 'token' ? 'a device\'s token' : 'the tunnel only',
    x.certificate === 'acme' ? 'from the ACME authority' : `the exit's own authority${x.on && !x.ca ? ' (not reported yet)' : ''}`,
    `${x.log_names ? 'names and counts' : 'counts only'}, ${x.keep_days} days`,
    may('settings') ? el('button', { class: 'btn sm', onclick: () => dnsForm(x, data.dns.zones) }, 'Change…') : '']));
  const rows = [];
  for (const p of data.people) {
    for (const d of p.devices) {
      const reached = d.hits.map((h) => `${h.resource}: ${h.requests}${h.denied ? ` (${h.denied} refused)` : ''}`).join('; ') || 'nothing';
      const stale = d.handshake_age === null ? (data.now - d.created_at) > data.unseen_days * 86400 : d.handshake_age > data.unseen_days * 86400;
      rows.push([p.owner, d.name + (d.groups.length ? ` (${d.groups.join(', ')})` : ''), d.exit, d.address,
        d.key_made_here ? 'made here, shown once' : 'made on the device',
        el('span', { class: stale ? 'bad' : '' }, age(d.handshake_age)), reached,
        el('span', { class: 'row' }, may('change') && dnsOn[d.exit] ? el('button', { class: 'btn sm', onclick: () => plan('dns-client-token', { device: d.name }) },
          data.dns.tokens[d.name] ? 'New DNS token…' : 'DNS token…') : '',
        may('change') ? el('button', { class: 'btn sm danger', onclick: () => plan('device-revoke', { name: d.name }) }, 'Revoke…') : '')]);
    }
  }
  fill($('#devices'), rows);
  fill($('#privres'), data.private.map((r) => [r.name, r.host + (r.port ? ` port ${r.port}` : ''), r.protocol, r.exits.join(', ') || '(no exit yet)',
    r.audience === 'both' ? 'remote devices and the internet' : 'remote devices only']));
};
let dnsEditing = null;
function dnsForm(x, zones) {
  dnsEditing = x.exit;
  const f = $('#dnsform');
  $('#dnsformtitle').textContent = `Encrypted DNS on ${x.exit}`;
  const z = f.querySelector('[name=zone]');
  z.replaceChildren(...zones.map((n) => el('option', { value: n }, `dns.${n}`)));
  z.value = x.zone;
  f.querySelector('[name=on]').checked = x.on;
  f.querySelector('[name=publish]').checked = x.publish;
  f.querySelector('[name=auth]').value = x.auth;
  f.querySelector('[name=log_names]').checked = x.log_names;
  f.querySelector('[name=ca_reset]').checked = false;
  f.querySelector('[name=keep_days]').value = String(x.keep_days);
  f.querySelector('[name=upstream]').value = x.upstream.map((u) => `${u.address}${u.port !== 853 ? `:${u.port}` : ''}#${u.name}`).join(', ');
  f.hidden = false;
}
$('#dnsplan').addEventListener('click', () => {
  const f = $('#dnsform');
  const v = (n) => f.querySelector(`[name=${n}]`);
  plan('dns-client-set', { exit: dnsEditing, on: v('on').checked, publish: v('publish').checked, zone: v('zone').value, auth: v('auth').value,
    log_names: v('log_names').checked, keep_days: Number(v('keep_days').value) || 7, upstream: splitList(v('upstream').value),
    ...(v('ca_reset').checked ? { ca_reset: true } : {}) });
  f.hidden = true;
});
$('#dnscancel').addEventListener('click', () => { $('#dnsform').hidden = true; });

$('#deviceform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const params = { name: f.name.value.trim(), owner: f.owner.value.trim(), exit: f.exit.value, groups: splitList(f.groups.value) };
  if (f.make.checked) params.make = true; else params.public_key = f.public_key.value.trim();
  plan('device-add', params);
});
$('#deviceform').addEventListener('change', (ev) => {
  if (ev.target.name !== 'make') return;
  const k = $('#deviceform').elements.public_key;
  k.disabled = ev.target.checked;
  if (ev.target.checked) k.value = '';
});

loaders.sites = async () => {
  const data = await api('GET', '/api/sites');
  fill($('#sites'), data.sites.map((s) => {
    const acts = el('span', { class: 'row' });
    if (may('settings') && s.state !== 'retired') {
      acts.append(el('button', { class: 'btn sm', onclick: () => openNodePolicy('site', s.name) }, 'Policy…'));
    }
    if (may('change') && s.state !== 'retired') {
      acts.append(el('button', { class: 'btn sm', onclick: () => {
        fieldsEditor('Allowed targets · ' + s.name, [
          ['allowed', 'Addresses with ports, separated by commas (append /udp for UDP)', s.allowed.join(', ')]
        ], v => plan('site-allow', {name:s.name, allowed:v.allowed}));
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
  await loadSiteDns();
};
// a site's LAN DNS (sitedns.py): its settings, its outside clients' tokens, and what LAN devices and DHCP are set to
let siteDnsData = null;
async function loadSiteDns() {
  siteDnsData = await api('GET', '/api/site-dns');
  fill($('#sitedns'), siteDnsData.sites.map((x) => {
    const acts = el('span', { class: 'row' });
    if (may('settings')) acts.append(el('button', { class: 'btn sm', onclick: () => siteDnsForm(x) }, 'Change…'));
    if (x.on) {
      acts.append(el('button', { class: 'btn sm', onclick: () => siteDnsSetup(x.site) }, 'Setup…'));
      if (may('change')) {
        acts.append(el('button', { class: 'btn sm', onclick: () => {
          fieldsEditor('DNS client · ' + x.site, [
            ['label', 'Client name (lowercase letters, digits and hyphens)', '', {required:true, pattern:'[a-z0-9-]+'}]
          ], v => plan('dns-site-client', {site:x.site, label:v.label}));
        } }, 'Token…'));
      }
    }
    const tokens = x.clients.map((c) => may('change') ? el('button', { class: 'btn sm danger', onclick: () => plan('dns-site-client', { site: x.site, label: c.label, revoke: true }) }, `${c.label} ✕`) : c.label);
    return [x.site, x.on ? x.state : 'off', x.on ? x.name : '', x.on ? `${x.listen}: 53, 853${x.doh ? `, ${x.doh_port}` : ''}` : '',
      x.on ? x.lan_ranges.join(', ') + (x.any_with_token ? `; with a token: ${x.token_sources.join(', ')}` : '') : '',
      x.certificate === 'acme' ? (x.cert_not_after ? `signed by ${x.issuer}` : `waiting for ${x.issuer || 'an exit of the site'}`) : `the connector's own authority${x.on && !x.ca ? ' (not reported yet)' : ''}`,
      el('span', { class: 'row' }, ...(tokens.length ? tokens : ['none'])), acts];
  }));
}
function siteDnsForm(x) {
  const f = $('#sitednsform');
  const v = (n) => f.querySelector(`[name=${n}]`);
  $('#sitednstitle').textContent = `Encrypted DNS for ${x.site}'s LAN`;
  v('site').replaceChildren(...siteDnsData.sites.map((s) => el('option', { value: s.site }, s.site)));
  v('site').value = x.site;
  v('zone').replaceChildren(...siteDnsData.zones.map((n) => el('option', { value: n }, `${x.site}.dns.${n}`)));
  v('zone').value = x.zone;
  v('pair').replaceChildren(el('option', { value: '' }, 'none'), ...siteDnsData.sites.filter((s) => s.site !== x.site).map((s) => el('option', { value: s.site }, s.site)));
  v('pair').value = x.pair || '';
  for (const k of ['on', 'dot', 'doh', 'fallback_plain', 'any_with_token', 'log_names']) v(k).checked = !!x[k];
  v('ca_reset').checked = false;
  v('listen').value = x.listen || '';
  v('lan_ranges').value = x.lan_ranges.join(', ');
  v('token_sources').value = x.token_sources.join(', ');
  v('doh_port').value = String(x.doh_port);
  v('keep_days').value = String(x.keep_days);
  v('upstream').value = x.upstream.map((u) => `${u.address}${u.port !== 853 ? `:${u.port}` : ''}#${u.name}`).join(', ');
  v('site').onchange = () => siteDnsForm(siteDnsData.sites.find((s) => s.site === v('site').value));
  f.hidden = false;
}
$('#sitednsplan').addEventListener('click', () => {
  const f = $('#sitednsform');
  const v = (n) => f.querySelector(`[name=${n}]`);
  plan('dns-site-set', { site: v('site').value, on: v('on').checked, listen: v('listen').value.trim(), lan_ranges: splitList(v('lan_ranges').value),
    zone: v('zone').value, dot: v('dot').checked, doh: v('doh').checked, doh_port: Number(v('doh_port').value) || 8853,
    upstream: splitList(v('upstream').value), fallback_plain: v('fallback_plain').checked, any_with_token: v('any_with_token').checked,
    token_sources: splitList(v('token_sources').value), pair: v('pair').value || null, log_names: v('log_names').checked,
    keep_days: Number(v('keep_days').value) || 7, ...(v('ca_reset').checked ? { ca_reset: true } : {}) });
  f.hidden = true;
});
$('#sitednscancel').addEventListener('click', () => { $('#sitednsform').hidden = true; });
// what LAN devices and DHCP are set to, with the connector's own authority to download when it is that one; a token only right after it is made
function showSiteDns(x, box = $('#sitednsshown')) {
  const download = (text, name, type) => el('a', { class: 'btn sm', download: name, href: `data:${type};charset=utf-8,${encodeURIComponent(text)}` }, `Download ${name}`);
  const kids = [el('h3', {}, `Encrypted DNS of ${x.site}'s LAN`),
    el('dl', { class: 'facts' }, el('dt', {}, 'DHCP'), el('dd', {}, x.dhcp), el('dt', {}, 'DNS over HTTPS'), el('dd', {}, el('code', {}, x.doh_url)),
      el('dt', {}, 'DNS over TLS'), el('dd', {}, el('code', {}, x.dot_host), ` (port ${x.dot_port})`)),
    el('span', { class: 'row' }, download(x.mobileconfig, `${x.site}-dns.mobileconfig`, 'application/x-apple-aspen-config'),
      x.ca_pem ? download(x.ca_pem, `${x.site}-dns-ca.crt`, 'application/x-x509-ca-cert') : '')];
  if (x.ca_problem) kids.push(el('p', { class: 'bad' }, x.ca_problem));
  if (x.pair_note) kids.push(el('p', { class: 'muted small' }, x.pair_note));
  for (const [title, text] of [['Android', x.android], ['Windows 11', x.windows], ['Linux (systemd-resolved)', x.linux]]) kids.push(el('h4', {}, title), el('pre', {}, text));
  if (x.token_included) kids.push(el('p', { class: 'muted small' }, 'These hold the token: it is shown only now and kept here as a hash only.'));
  box.replaceChildren(...kids);
  box.hidden = false;
}
async function siteDnsSetup(site) { showSiteDns(await api('GET', `/api/site-dns/${encodeURIComponent(site)}/setup`)); }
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

// ── domains: where their DNS lives, their records, and the keys of the PowerDNS-compatible API ──
let domainData = null;
let zoneOpen = null;
let recordDraft = { set: [], remove: [], pin: [] };
const HOSTED = { exits: 'the exits (nameservers)', provider: 'provider', manual: 'by hand', internal: 'private networks only' };
const pdnsUrl = () => `${location.origin}/api/v1`;

function fieldInputs(box, names, secret, prefix) {
  box.replaceChildren(...names.map((n) => el('label', { class: 'field' }, n.replace(/_/g, ' '),
    el('input', { name: `${prefix}${n}`, autocomplete: 'off', ...(secret ? { type: 'password' } : {}) }))));
}

function domainFormShape() {
  const f = $('#domainform').elements;
  const internal = f.kind.value === 'internal';
  const hosting = internal ? 'internal' : f.hosting.value;
  for (const node of document.querySelectorAll('#domainform [data-for]')) {
    const want = node.dataset.for;
    node.hidden = !(want === 'external' ? !internal : want === 'internal' ? internal : want === hosting);
  }
  if (!domainData) return;
  const prov = domainData.providers.find((x) => x.kind === f.provider.value);
  if (prov && $('#provfields').dataset.kind !== prov.kind) {
    $('#provfields').dataset.kind = prov.kind;
    $('#provfields').replaceChildren();
    const opts = el('div', { class: 'stack' }); const secs = el('div', { class: 'stack' });
    fieldInputs(opts, prov.options, false, 'opt_');
    fieldInputs(secs, prov.secrets, true, 'sec_');
    $('#provfields').append(opts, secs, el('p', { class: 'muted small' }, prov.tested === 'real'
      ? 'Tested against the real server software.' : 'Tested against a stand-in of its API, not the provider itself.'));
  }
  const lan = domainData.lan.find((x) => x.kind === f.lan.value);
  if ((lan ? lan.kind : '') !== ($('#lanfields').dataset.kind || '')) {
    $('#lanfields').dataset.kind = lan ? lan.kind : '';
    $('#lanfields').replaceChildren();
    if (lan) {
      const box = el('div', { class: 'stack' });
      fieldInputs(box, ['url', ...lan.options], false, 'lan_');
      const sec = el('div', { class: 'stack' });
      fieldInputs(sec, lan.secrets, true, 'lansec_');
      $('#lanfields').append(box, sec);
    }
  }
}

function collect(prefix) {
  const out = {};
  for (const i of document.querySelectorAll(`#domainform input[name^="${prefix}"]`)) if (i.value.trim()) out[i.name.slice(prefix.length)] = i.value.trim();
  return out;
}

function domainParams(f, adding) {
  const p = { name: f.name.value.trim() };
  if (adding) p.kind = f.kind.value;
  const internal = f.kind.value === 'internal';
  if (adding && !internal) p.hosting = f.hosting.value;
  if (f.wildcard.checked) p.wildcard = true;
  if (!internal && f.hosting.value === 'provider') {
    p.provider = f.provider.value;
    p.options = collect('opt_');
    p.secret = collect('sec_');
  }
  if (!internal && f.hosting.value === 'exits') {
    p.exits = splitList(f.exits.value);
    if (f.sec_name.value.trim()) p.secondary = { name: f.sec_name.value.trim(), address: f.sec_address.value.trim() };
    if (f.dnssec.checked) { p.dnssec = true; p.dnssec_algorithm = Number(f.dnssec_algorithm.value); }
  }
  if (internal && f.lan.value) p.lan = { kind: f.lan.value, ...collect('lan_'), secret: collect('lansec_') };
  return p;
}

$('#domainform').addEventListener('change', domainFormShape);
$('#domainform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  plan('domain-add', domainParams(ev.target.elements, true));
});

function certText(d) {
  const bits = [];
  if (d.wildcard) bits.push(`*.${d.name} (DNS-01)`);
  if (d.kind === 'internal') bits.push(d.parent ? `names here, proved in ${d.parent}` : 'self-signed (no external domain above it)');
  return bits.join('; ') || 'per resource (HTTP-01)';
}

function stateText(d) {
  if (d.sync_error) return el('span', { class: 'bad' }, `not written: ${d.sync_error}`);
  if (d.drift.length) return el('span', { class: 'bad' }, `${d.drift.length} changed there`);
  if (d.hosting === 'manual') return 'kept here';
  return d.synced_at ? `written ${when(d.synced_at)}` : 'not written yet';
}

loaders.domains = async () => {
  domainData = await api('GET', '/api/domains');
  const f = $('#domainform').elements;
  if (!f.provider.options.length) {
    f.provider.replaceChildren(...domainData.providers.map((x) => el('option', { value: x.kind }, x.label + (x.tested === 'real' ? '' : ' (tested against a stand-in)'))));
    f.dnssec_algorithm.replaceChildren(...domainData.dnssec_algorithms.map((x) => el('option', { value: String(x.number) }, x.label + (x.default ? ' (the default)' : ''))));
    f.dnssec_algorithm.value = String(domainData.dnssec_algorithms.find((x) => x.default).number);
    f.lan.append(...domainData.lan.map((x) => el('option', { value: x.kind }, x.label)));
    $('#recordform').elements.type.replaceChildren(...domainData.types.map((t) => el('option', {}, t)));
  }
  domainFormShape();
  $('#pdnsurl').textContent = pdnsUrl();
  const waiting = domainData.domains.filter((d) => d.drift.length || d.sync_error).length;
  $('#dnsbadge').hidden = !waiting;
  $('#dnsbadge').textContent = String(waiting);
  fill($('#domains'), domainData.domains.map((d) => {
    const acts = el('span', { class: 'row' });
    if (may('change')) acts.append(el('button', { class: 'btn sm pri', onclick: () => openPublish(d.name) }, 'Add subdomain'));
    acts.append(el('button', { class: 'btn sm', onclick: () => openZone(d.name) }, 'Records…'));
    if (may('settings')) {
      acts.append(el('button', { class: 'btn sm', onclick: () => changeDomain(d) }, 'Change…'));
      acts.append(el('button', { class: 'btn sm danger', onclick: () => plan('domain-remove', { name: d.name }) }, 'Remove…'));
    }
    const host = d.hosting === 'provider' ? `${d.provider_label}${d.tested === 'real' ? '' : ' (tested against a stand-in)'}` : HOSTED[d.hosting];
    const ttl = d.follow_ttl ? `; records that follow the exits: TTL ${d.follow_ttl.effective} s${d.follow_ttl.why ? ` (${d.follow_ttl.why})` : ''}` : '';
    const where = `${host}${ttl}`;
    return [d.name, d.kind, where, d.nameservers.join(', ') || (d.hosting === 'provider' ? 'the provider\'s' : ''),
      certText(d), d.resources.join(', ') || 'none', stateText(d), acts];
  }));
  const hand = domainData.by_hand || [];
  $('#dnsbyhand').hidden = !hand.length;
  fill($('#dnsbyhandlist'), hand.map((r) => [r.name, r.type, r.value, r.of]));
  const zsel = $('#dnskeyform').elements.zone;
  const was = zsel.value;
  zsel.replaceChildren(...domainData.domains.map((d) => el('option', { value: d.name }, d.name)));
  if (was) zsel.value = was;
  fill($('#dnskeys'), domainData.keys.map((k) => [k.name, k.scopes.join('; '), `${when(k.created_at)} by ${k.created_by}`, when(k.last_used), String(k.uses),
    may('settings') ? el('button', { class: 'btn sm danger', onclick: () => plan('dnskey-revoke', { name: k.name }) }, 'Revoke…') : '']));
  if (zoneOpen && domainData.domains.some((d) => d.name === zoneOpen)) await openZone(zoneOpen, false);
  else $('#zone').hidden = true;
};

function changeDomain(d) {
  const check = {type:'checkbox'};
  const fields = [['wildcard', 'Wildcard certificate for *.' + d.name, d.wildcard, check]];
  const secondary = d.secondary ? d.secondary.name + ' ' + d.secondary.address : '';
  const provider = d.hosting === 'provider' && domainData.providers.find(x => x.kind === d.provider);
  if (d.hosting === 'exits') {
    fields.push(['exits', 'Nameserver exits in order, separated by commas', d.exits.join(', ')],
      ['secondary', 'External secondary (name and address, blank for none)', secondary],
      ['signed', 'Sign with DNSSEC' + (d.dnssec ? ' · ' + d.dnssec_text : ''), d.dnssec, check]);
    if (!d.dnssec) fields.push(['algorithm', 'DNSSEC algorithm (fixed while signed)', d.dnssec_algorithm,
      {choices:domainData.dnssec_algorithms.map(x => [x.number, x.label])}]);
  }
  if (provider) {
    fields.push(['rotate', 'Replace provider credentials', false, check]);
    for (const k of provider.secrets) fields.push(['secret_' + k, k.replace(/_/g, ' '), '', {type:'password', autocomplete:'new-password'}]);
  }
  const inputs = fieldsEditor('Change · ' + d.name, fields, v => {
    const params = {name:d.name};
    if (v.wildcard !== d.wildcard) params.wildcard = v.wildcard;
    if (d.hosting === 'exits') {
      if (v.exits !== d.exits.join(', ')) params.exits = splitList(v.exits);
      const [name, address] = splitList(v.secondary);
      if (v.secondary !== secondary) params.secondary = name ? {name, address:address || ''} : null;
      if (v.signed !== d.dnssec) params.dnssec = v.signed;
      if (v.signed && !d.dnssec) params.dnssec_algorithm = v.algorithm;
    }
    if (v.rotate) params.secret = Object.fromEntries(provider.secrets.map(k => [k, v['secret_' + k]]));
    plan('domain-change', params);
  });
  if (inputs.algorithm) {
    inputs.signed.onchange = () => { inputs.algorithm.disabled = !inputs.signed.checked; };
    inputs.signed.onchange();
  }
  if (provider) {
    inputs.rotate.onchange = () => {
      for (const k of provider.secrets) inputs['secret_' + k].disabled = !inputs.rotate.checked;
    };
    inputs.rotate.onchange();
  }
}

async function openZone(name, scroll = true) {
  const z = await api('GET', `/api/domains/${encodeURIComponent(name)}`);
  const d = domainData.domains.find((x) => x.name === name);
  if (zoneOpen !== name) recordDraft = { set: [], remove: [], pin: [] };
  zoneOpen = name;
  $('#zone').hidden = false;
  $('#zonetitle').textContent = `Records of ${name}`;
  const facts = $('#zonefacts');
  facts.replaceChildren();
  const fact = (k, v) => facts.append(el('dt', {}, k), el('dd', {}, v));
  fact('Where its DNS lives', d.hosting === 'provider' ? d.provider_label : HOSTED[d.hosting]);
  if (d.hosting === 'exits') {
    fact('Nameservers, at the registrar', d.nameservers.join(', '));
    for (const g of d.glue) fact(`Glue for ${g.name}`, g.address ? `${g.address} (exit ${g.exit})` : `exit ${g.exit} has no public address yet`);
    if (d.secondary) fact('External secondary', `${d.secondary.name} at ${d.secondary.address}: let it transfer the zone from the exits`);
    if (d.dnssec) fact('DNSSEC', d.dnssec_text);
    if (d.dnssec) fact('DS records, at the registrar', d.ds.length ? d.ds.join('\n') : 'made with the first write');
  }
  if (d.hosting === 'manual') fact('Its DNS', 'export the zone file below and load it where the domain\'s DNS lives');
  for (const w of d.warnings) fact('Warning', w);
  const drift = $('#zonedrift');
  drift.hidden = !z.drift.length;
  const vals = (rr) => (rr ? `${rr.ttl} ${rr.values.join(', ')}` : 'not there');
  fill($('#driftrows'), z.drift.map((x) => [`${x.name} ${x.type}`, vals(x.want), vals(x.have)]));
  $('#zonefindings').replaceChildren(...z.findings.map((x) => el('li', { class: x.level === 'crit' ? 'bad' : 'warn' }, x.text)));
  fill($('#records'), z.records.map((r) => {
    const acts = el('span', { class: 'row' });
    if (may('change')) {
      const protectedRr = r.managed === 'ns' || String(r.managed || '').startsWith('glue:');
      acts.append(el('button', { class: 'btn sm', onclick: () => editRecord(r) }, r.managed ? 'Override…' : 'Edit…'));
      if (r.managed) acts.append(el('button', { class: 'btn sm', onclick: () => draft('pin', { name: r.name, type: r.type, pinned: !r.pinned }) }, r.pinned ? 'Unpin' : 'Pin'));
      if (!protectedRr) acts.append(el('button', { class: 'btn sm danger', onclick: () => draft('remove', { name: r.name, type: r.type }) }, 'Remove'));
    }
    return [r.name, r.type, String(r.ttl), r.values.join('\n'), r.managed ? `${labelOf(r.managed)}${r.pinned ? ' (pinned)' : ''}` : 'you', acts];
  }));
  $('#zoneexport').href = `/api/domains/${encodeURIComponent(name)}/export`;
  $('#zoneexport').setAttribute('download', `${name}.zone`);
  showDraft();
  if (scroll) $('#zone').scrollIntoView({ block: 'start' });
}

function labelOf(m) {
  if (m === 'ns') return 'the controller: its nameservers';
  const [kind, who] = [m.split(':')[0], m.split(':').slice(1).join(':')];
  return { resource: `the controller: resource ${who}`, glue: `the controller: glue for exit ${who}`, key: `API key ${who}`,
    acme: `certificates of exit ${who}` }[kind] || m;
}

function editRecord(r) {
  const f = $('#recordform').elements;
  f.name.value = r.name; f.type.value = r.type; f.ttl.value = String(r.ttl); f.values.value = r.values.join('\n');
  $('#recordformtitle').textContent = r.managed ? `Override ${r.name} ${r.type}: it becomes yours and the controller leaves it` : `Change ${r.name} ${r.type}`;
  f.values.focus();
}

function draft(what, item) {
  const same = (x) => x.name === item.name && x.type === item.type;
  for (const k of ['set', 'remove', 'pin']) recordDraft[k] = recordDraft[k].filter((x) => !same(x));
  recordDraft[what].push(item);
  showDraft();
}

function showDraft() {
  const items = [...recordDraft.set.map((r) => ['set', `${r.name} ${r.type} ${r.ttl || ''} ${r.values.join(', ')}`, r]),
    ...recordDraft.remove.map((r) => ['remove', `${r.name} ${r.type}`, r]),
    ...recordDraft.pin.map((r) => [r.pinned ? 'pin' : 'unpin', `${r.name} ${r.type}`, r])];
  $('#recorddraft').replaceChildren(...items.map(([what, text, r]) => el('li', {}, `${what}: ${text} `,
    el('button', { class: 'btn sm ghost', type: 'button', onclick: () => {
      for (const k of ['set', 'remove', 'pin']) recordDraft[k] = recordDraft[k].filter((x) => x !== r);
      showDraft();
    } }, 'Drop'))));
  $('#recordplan').disabled = !items.length;
}

$('#recordform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const rr = { name: f.name.value.trim(), type: f.type.value, values: f.values.value.split('\n').map((v) => v.trim()).filter(Boolean) };
  if (f.ttl.value.trim()) rr.ttl = Number(f.ttl.value);
  draft('set', rr);
  ev.target.reset();
  $('#recordformtitle').textContent = 'Add or change a record';
});
$('#recordplan').addEventListener('click', () => plan('records-set', { zone: zoneOpen, ...recordDraft }));
$('#recorddrop').addEventListener('click', () => { recordDraft = { set: [], remove: [], pin: [] }; showDraft(); });
$('#zoneclose').addEventListener('click', () => { zoneOpen = null; $('#zone').hidden = true; });
$('#driftover').addEventListener('click', () => plan('dns-sync', { name: zoneOpen, resolve: 'overwrite' }));
$('#driftadopt').addEventListener('click', () => plan('dns-sync', { name: zoneOpen, resolve: 'adopt' }));

function importShape() {
  const src = $('#importform').elements.source.value;
  for (const node of document.querySelectorAll('#importform [data-from]')) node.hidden = node.dataset.from !== src;
}
$('#importform').addEventListener('change', async (ev) => {
  importShape();
  if (ev.target.name === 'file' && ev.target.files.length) $('#importform').elements.text.value = await ev.target.files[0].text();
});
$('#importform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const p = { zone: zoneOpen, source: f.source.value, replace: f.replace.checked };
  if (p.source === 'zonefile') p.text = f.text.value;
  if (p.source === 'axfr') {
    p.server = f.server.value.trim();
    if (f.port.value.trim()) p.port = Number(f.port.value);
    if (f.tsig_name.value.trim()) { p.tsig_name = f.tsig_name.value.trim(); p.tsig_secret = f.tsig_secret.value.trim(); }
  }
  f.tsig_secret.value = '';
  plan('zone-import', p);
});
importShape();

$('#dnskeyform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  plan('dnskey-add', { name: f.name.value.trim(), scopes: [{ zone: f.zone.value, names: splitList(f.names.value).length ? splitList(f.names.value) : ['*'],
    types: splitList(f.types.value).map((t) => t.toUpperCase()) }] });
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
      fieldsEditor('Endpoint · ' + m.name, [
        ['endpoint', 'Public address or address:port', m.endpoint, {required:true}]
      ], v => plan('exit-endpoint', {name:m.name, endpoint:v.endpoint}));
    } }, 'Endpoint…') : '']));
  fill($('#netpairs'), n.pairs.map((p) => [p.ends.join(' and '), p.psk ? (p.renew ? 'yes, renewal asked' : 'yes') : `none: ${p.why}`,
    p.gen ? String(p.gen) : '', when(p.made_at)]));
};

loaders.relays = async () => netPaths(await api('GET', '/api/net/paths'));

// Relays: the probes' reports, what the controller chooses, the relays staged by the ring-policy plan, the signed paths each node
// uses, and the switches the nodes made.
const PATH_WHY = {
  'no-relay': 'no node may relay for it', down: 'direct down', 'no-candidate': 'direct down, no relay reaches both ends',
  blip: 'direct down, not for long enough yet', up: 'direct up', unknown: 'not measured yet', back: 'direct back, held long enough',
  returning: 'direct back, not for long enough yet', stale: 'the last test is too old to act on',
};
const SWITCH_WHY = {
  down: 'direct path down', 'relay-down': 'the relay path went down', exhausted: 'every relay down: direct again',
  rerank: 'another relay put first', trial: 'direct again: the trial passed', withdrawn: 'the relay was taken out of the paths',
};
const RING_POLICY = ['probe_every', 'misses', 'down_after', 'up_after', 'better_by', 'backups'];
const secsAgo = (ts, now) => (ts ? `${Math.max(0, now - ts)} s ago` : 'never');
function netPaths(p) {
  const msg = $('#netpathsmsg');
  msg.hidden = !(p.problems && p.problems.length);
  if (!msg.hidden) say(msg, p.problems.join(' '), false);
  const now = p.now || Math.floor(Date.now() / 1000);
  const dl = $('#relayinfo');
  dl.replaceChildren();
  if (!p.network) {
    dl.append(el('dt', {}, 'State'), el('dd', {}, 'No network yet: it is made when the first node enrols.'));
  } else {
    for (const [k, v] of [['Relaying', p.observe ? 'not staged yet: the nodes measure only' : `${p.staged.length} relay port(s) staged`],
      ['Relay ports (UDP)', p.ports.join('-')]]) dl.append(el('dt', {}, k), el('dd', {}, v));
  }
  fill($('#netrelays'), p.pairs.map((c) => [`${c.a} and ${c.b}`, c.caller,
    c.now ? (c.now.mode === 'relay' ? `through ${c.now.via}` : 'direct') : 'not reported',
    c.mode === 'relay' ? 'a relay' : 'direct', c.primary || '', (c.backups || []).join(', '), PATH_WHY[c.why] || c.why]));
  fill($('#ringstaged'), (p.staged || []).map((x) => [x.ends.join(' and '), x.relay, String(x.port), x.caller]));
  fill($('#ringsigned'), p.nodes.filter((n) => n.paths.made || n.paths.in_use || n.paths.error).map((n) => [n.name,
    n.paths.made ? `#${n.paths.made}` : 'none', n.paths.in_use ? `#${n.paths.in_use}` : 'none', String(n.paths.steers || 0),
    String(n.paths.forwards || 0), n.paths.error ? `not taken: ${n.paths.error}` : n.paths.stale ? 'stale: kept, nothing torn down'
      : n.paths.made && n.paths.in_use !== n.paths.made ? 'waiting for its next pull' : 'in use']));
  fill($('#ringswitches'), (p.switches || []).map((w) => [secsAgo(w.at, now), w.node, w.peer, w.from, w.to, SWITCH_WHY[w.cause] || w.cause]));
  fill($('#netprobes'), p.nodes.map((n) => [n.name, n.kind, n.relay ? 'yes' : 'no', n.probes.join(', ') || 'none',
    n.probe.seen ? secsAgo(n.probe.written, now) : 'no report yet']));
  fill($('#netmatrix'), p.matrix.map((r) => [r.by, r.by === r.a ? r.b : r.a,
    r.mode === 'relay' ? `relayed through ${r.via}` : r.stale ? `${r.state} (stale)` : r.state,
    r.since ? secsAgo(r.since, now) : '', r.rtt_ms == null ? '' : `${r.rtt_ms} ms`, secsAgo(r.handshake, now)]));
  const f = $('#ringform').elements;
  f.exits_eligible.checked = p.exits_eligible !== false;
  if (p.policy) {
    for (const k of RING_POLICY) f[k].value = p.policy[k];
    f.trial_backoff.value = (p.policy.trial_backoff || []).join(', ');
  }
  fill($('#ringnodes'), p.nodes.filter((n) => n.kind === 'exit' || n.kind === 'site').map((n) => [n.name, n.kind,
    el('input', { type: 'checkbox', 'data-node': n.name, 'data-key': 'relay', ...(n.relay_own ? { checked: '' } : {}), 'aria-label': `${n.name} relays` }),
    el('input', { 'data-node': n.name, 'data-key': 'domain', value: n.domain || '', placeholder: 'rack-a', 'aria-label': `${n.name} failure domain` }),
    n.kind === 'site' ? el('input', { 'data-node': n.name, 'data-key': 'endpoint', value: n.endpoint || '', placeholder: '203.0.113.20:51820',
      'aria-label': `${n.name} relays at` }) : '']));
}
$('#ringform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const policy = Object.fromEntries(RING_POLICY.map((k) => [k, Number(f[k].value)]));
  const tb = splitList(f.trial_backoff.value).map(Number);
  if (tb.length) policy.trial_backoff = tb;
  const nodes = {};
  for (const input of ev.target.querySelectorAll('[data-node]')) {
    const n = (nodes[input.dataset.node] = nodes[input.dataset.node] || {});
    const k = input.dataset.key;
    n[k] = k === 'relay' ? input.checked : input.value.trim() || null;
  }
  for (const n of Object.values(nodes)) if (n.endpoint === undefined) delete n.endpoint;
  plan('ring-policy', { exits_eligible: f.exits_eligible.checked, policy, nodes });
});
$('#netrenew').addEventListener('click', () => plan('net-renew', {}));

// ── set up hosts by hand (deploy-kit): the same questions as the main controller's wizard, files instead of a plan of steps ──
function kitField(label, name, placeholder, extra = {}) {
  return el('label', { class: 'field' }, label, ' ', el('input', { name, placeholder, ...extra }));
}
function kitRow(box, kind) {
  const rm = el('button', { type: 'button', class: 'btn sm danger' }, 'Remove');
  const row = kind === 'exit'
    ? el('fieldset', { class: 'card row wrap', 'data-kind': 'exit' }, el('legend', {}, 'Exit'),
      kitField('Name', 'name', 'exit1', { required: 'required', pattern: '[a-z0-9][a-z0-9-]{0,62}' }), kitField('Public address', 'address', '203.0.113.7'),
      kitField('Devices\' port (udp)', 'devices_port', '(none)', { inputmode: 'numeric' }),
      kitField('Proxmox VE: public interface', 'iface', 'vmbr0 (only for a guest)'), kitField('its public address', 'public', '203.0.113.7'),
      kitField('the guest\'s address', 'guest', '10.10.10.20'),
      el('label', { class: 'check' }, el('input', { type: 'checkbox', name: 'dns' }), 'a nameserver of a domain (Domains): publishes 53, udp and tcp'), rm)
    : el('fieldset', { class: 'card row wrap', 'data-kind': 'site' }, el('legend', {}, 'Site'),
      kitField('Name', 'name', 'home', { required: 'required', pattern: '[a-z0-9][a-z0-9-]{0,62}' }),
      kitField('Allows', 'allow', '192.168.1.10:443, 192.168.1.20:53/udp'), rm);
  rm.addEventListener('click', () => row.remove());
  box.append(row);
  $('input', row).focus();
}
$('#kitaddexit').addEventListener('click', () => kitRow($('#kitexits'), 'exit'));
$('#kitaddsite').addEventListener('click', () => kitRow($('#kitsites'), 'site'));
function kitAnswers() {
  const val = (row, n) => ($(`[name="${n}"]`, row).value || '').trim();
  const exits = [...document.querySelectorAll('#kitexits fieldset')].map((r) => {
    const e = { name: val(r, 'name'), address: val(r, 'address'), devices_port: val(r, 'devices_port') };
    if (val(r, 'iface') || val(r, 'guest')) e.proxmox = { iface: val(r, 'iface'), public: val(r, 'public'), guest: val(r, 'guest') };
    if ($('[name="dns"]', r).checked) e.dns = true;
    return e;
  });
  const sites = [...document.querySelectorAll('#kitsites fieldset')].map((r) => ({ name: val(r, 'name'), allow: splitList(val(r, 'allow')) }));
  return { url: $('#kitform [name="url"]').value.trim(), exits, sites };
}
$('#kitform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  say($('#kitmsg'), '');
  plan('deploy-kit', kitAnswers());
});
loaders.setup = async () => {
  const s = await api('GET', '/api/settings');
  const url = $('#kitform [name="url"]');
  if (!url.value && s.url) url.value = s.url;
};

// Each host's files, shown once: a block per host with a copy and a download per file.
function showKit(kit) {
  const box = $('#shownkit');
  box.replaceChildren();
  for (const [host, files] of Object.entries(kit)) {
    const part = el('div', { class: 'card' }, el('h3', {}, host));
    for (const [name, text] of Object.entries(files)) {
      const copy = el('button', { type: 'button', class: 'btn sm' }, 'Copy');
      copy.addEventListener('click', () => navigator.clipboard && navigator.clipboard.writeText(text));
      const dl = el('a', { class: 'btn sm', href: `data:text/plain;charset=utf-8,${encodeURIComponent(text)}`, download: name }, 'Download');
      part.append(el('p', { class: 'row' }, el('b', {}, name), copy, dl), el('pre', {}, text));
    }
    box.append(part);
  }
  $('#shownvalue').textContent = '';
  say($('#shownhelp'), 'Copy each host\'s files to it and run setup.sh there as root. The tokens are good for 24 hours and shown only now.', true);
  $('#shownhelp').className = 'muted small';
  box.hidden = false;
  $('#shown').hidden = false;
}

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

// ── monitoring: per resource, per node, the alerts ──────────────────
const num = (n) => Number(n || 0).toLocaleString();
const ago = (ts, now) => (ts ? `${Math.max(0, Math.round((now - ts) / 60))} min ago` : 'never');

function spark(hours) {
  const top = Math.max(1, ...hours.map((h) => h.requests));
  return el('span', { class: 'spark', title: 'requests an hour, the last 24 hours (red: an hour with WAF blocks)' },
    ...hours.map((h) => el('i', { class: `h${Math.round((h.requests / top) * 8)}${h.blocks ? ' blk' : ''}` })));
}

async function blockCountry(resource, cc) {
  if (!resource || !cc) return;
  const r = await api('GET', `/api/rules/${encodeURIComponent(resource)}`);
  plan('rules-set', { resource, rules: [{ action: 'deny', match: { source: ['any'], country: [cc] }, comment: `blocked from the Visitors map` }, ...r.rules] });
}

function banAddress(address) {
  api('GET', '/api/visitors?days=1').then((v) => {
    const entries = v.bans.filter((b) => b.address !== address);
    entries.push({ address, comment: 'from the visitors table' });
    plan('ban-set', { entries });
  }).catch((err) => say($('#banner'), err.message));
}

async function openMonitor(name) {
  const d = await api('GET', `/api/monitor/${encodeURIComponent(name)}`);
  $('#mondetail').hidden = false;
  $('#mondetailtitle').textContent = `${d.name} (${d.domain}), the last ${d.days} days`;
  $('#moncards').replaceChildren(card('Requests', num(d.week.requests)), card('Client errors (4xx)', num(d.week.errors_4xx)),
    card('Server errors (5xx)', num(d.week.errors_5xx)), card('Refused by a rule', num(d.week.denied)),
    card('WAF matches', num(d.week.waf_matches)), card('WAF blocks', num(d.week.waf_blocks)),
    card('Bytes in / out', `${num(d.week.bytes_in)} / ${num(d.week.bytes_out)}`));
  fill($('#montopclients'), d.clients.map((c) => [c.address, c.country, c.asn ? `AS${c.asn} ${c.asn_name}` : '', num(c.requests), num(c.blocked),
    may('change') ? el('button', { class: 'btn sm danger', onclick: () => banAddress(c.address) }, 'Ban…') : '']));
  fill($('#montopcountries'), d.countries.map((c) => [c.country || 'unknown', num(c.requests), num(c.addresses), num(c.denied),
    may('change') && c.country ? el('button', { class: 'btn sm danger', onclick: () => blockCountry(d.name, c.country) }, 'Block…') : '']));
  fill($('#montoppaths'), d.paths.map((p) => [p.path, num(p.requests), num(p.errors)]));
  fill($('#monrules'), d.rules.map((r) => [String(r.position), r.text, num(r.hits), r.last_hit ? when(r.last_hit) : `none since ${when(r.since)}`]));
  fill($('#monwafrules'), d.waf_rules.map((r) => [r.rule_id, r.message, num(r.matches), num(r.blocked)]));
  fill($('#monwaf'), d.waf.map((w) => [when(w.at), `${w.client} ${w.country}`, `${w.method} ${w.path} → ${w.status}`, `${w.rule_id} ${w.message}`, w.blocked ? 'yes' : 'no']));
  $('#mondetail').scrollIntoView({ block: 'start' });
}

loaders.monitor = async (refresh = false) => {
  const [m, a] = await Promise.all([api('GET', '/api/monitor'), api('GET', '/api/alerts')]);
  $('#keepdays').textContent = String(m.keep_days);
  fill($('#alerts'), a.alerts.map((x) => [el('span', { class: `level ${x.level}` }, x.level), x.text, when(x.first_at),
    x.notified_at ? when(x.notified_at) : 'not sent', x.cleared_at ? `cleared ${when(x.cleared_at)}` : 'open']));
  const open = a.alerts.filter((x) => !x.cleared_at).length;
  $('#alertbadge').hidden = !open;
  $('#alertbadge').textContent = String(open);
  fill($('#monres'), m.resources.map((r) => [r.name, num(r.day.requests), spark(r.hours), num(r.day.errors_4xx + r.day.errors_5xx),
    num(r.day.denied), num(r.day.waf_blocks), `${num(r.week.requests)} requests, ${num(r.week.waf_blocks)} blocks`,
    el('button', { class: 'btn sm', onclick: () => openMonitor(r.name).catch((err) => say($('#banner'), err.message)) }, 'Details')]));
  fill($('#monnodes'), m.nodes.map((n) => [n.name, n.kind,
    n.status_at ? `${n.release || 'older than 0.6.16'}${n.behind ? ` (behind ${m.release})` : ''}` : '', ago(n.last_pull, m.now), `${n.applied} / ${n.made}`,
    n.handshakes.map((h) => `${h.peer}: ${h.age === null ? 'never' : `${h.age} s`}`).join(', ') || 'none',
    n.certs.map((c) => `${c.domain}: ${c.placeholder ? 'self-signed until issued' : `until ${new Date(c.not_after * 1000).toLocaleDateString()}`}`).join(', ') || (n.kind === 'exit' ? 'none' : ''),
    `in ${num((n.counters.dropped_in || {}).packets)}, out ${num((n.counters.dropped_out || {}).packets)}` + (n.bans_total ? `, ${num(n.bans_total)} CrowdSec bans` : ''),
    ago(n.status_at, m.now)]));
  fill($('#mondns'), m.device_dns.map((d) => [d.exit, d.device === '-' ? '(no device: refused)' : d.device, num(d.queries), num(d.nxdomain),
    num(d.refused), num(d.servfail)]));
  if (refresh) return;
  const f = $('#alertform').elements;
  f.webhook.value = a.notify.webhook;
  for (const k of ['to', 'from', 'host', 'port', 'user']) f[k].value = a.notify.email[k] || '';
  for (const k of Object.keys(a.thresholds)) f[k].value = String(a.thresholds[k]);
  $('#alertsecrets').textContent = `SMTP password: ${a.secrets.smtp_password ? 'set' : 'not set'}; webhook token: ${a.secrets.webhook_token ? 'set' : 'not set'}.`;
};

$('#alertform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const thresholds = {};
  for (const k of ['cert_days', 'silent_minutes', 'handshake_seconds', 'waf_spike_min', 'waf_spike_factor', 'device_unseen_days']) if (f[k].value) thresholds[k] = Number(f[k].value);
  plan('alerts-set', { webhook: f.webhook.value.trim(), thresholds,
    email: { to: f.to.value.trim(), from: f.from.value.trim(), host: f.host.value.trim(), port: Number(f.port.value) || 587, user: f.user.value.trim() } });
});

// ── visitors: the map, countries, addresses, bans ───────────────────
let worldmap = null;
const VISIT = { country: '' };

async function drawMap(countries) {
  if (!worldmap) worldmap = await api('GET', '/worldmap.json');
  const svg = $('#worldmap');
  const ns = 'http://www.w3.org/2000/svg';
  const by = Object.fromEntries(countries.map((c) => [c.country, c.requests]));
  const top = Math.max(1, ...countries.filter((c) => c.country).map((c) => c.requests));
  const paths = [];
  for (const [cc, c] of Object.entries(worldmap.countries)) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', c.d);
    const n = by[cc] || 0;
    const shade = n ? Math.min(5, 1 + Math.floor((Math.log(n) / Math.log(top + 1)) * 5)) : 0;
    p.setAttribute('class', `s${shade}${cc === VISIT.country ? ' sel' : ''}`);
    const t = document.createElementNS(ns, 'title');
    t.textContent = `${c.name}: ${num(n)} requests`;
    p.append(t);
    p.addEventListener('click', () => { $('#visitform').elements.country.value = cc; loaders.visitors(); });
    paths.push(p);
  }
  svg.replaceChildren(svg.querySelector('title'), ...paths);
  $('#mapscale').replaceChildren(...[0, 1, 2, 3, 4, 5].map((i) => el('i', { class: `s${i}` })));
}

const countryName = (cc) => (worldmap && worldmap.countries[cc] ? `${worldmap.countries[cc].name} (${cc})` : cc || 'unknown');

loaders.visitors = async () => {
  const f = $('#visitform').elements;
  VISIT.country = f.country.value.trim().toUpperCase();
  const q = new URLSearchParams({ days: f.days.value || '14' });
  if (f.resource.value) q.set('resource', f.resource.value);
  if (VISIT.country) q.set('country', VISIT.country);
  const v = await api('GET', `/api/visitors?${q}`);
  $('#vkeepdays').textContent = String(v.keep_days);
  const sel = f.resource;
  const chosen = sel.value;
  sel.replaceChildren(el('option', { value: '' }, 'all'), ...v.resources.map((r) => el('option', { value: r }, r)));
  sel.value = chosen;
  await drawMap(v.countries);
  fill($('#vcountries'), v.countries.map((c) => [countryName(c.country), num(c.requests), num(c.addresses), num(c.denied), num(c.blocked),
    c.resources.join(', '),
    may('change') && c.country && chosen ? el('button', { class: 'btn sm danger', onclick: () => blockCountry(chosen, c.country) }, `Block on ${chosen}…`) : '']));
  $('#vaddrtitle').textContent = VISIT.country ? `Addresses from ${countryName(VISIT.country)}` : 'Addresses';
  fill($('#vaddrs'), v.addresses.map((a) => [a.device ? `${a.device} (device, ${a.address})` : a.address, a.country, a.asn ? `AS${a.asn} ${a.asn_name}` : '', num(a.requests), num(a.denied), num(a.blocked),
    when(a.first_seen), when(a.last_seen), a.resources.map((r) => `${r.resource} ${num(r.requests)}`).join(', '),
    may('change') ? el('button', { class: 'btn sm danger', onclick: () => banAddress(a.address) }, 'Ban…') : '']));
  fill($('#vbans'), v.bans.map((b) => [b.address, b.comment,
    may('change') ? el('button', { class: 'btn sm', onclick: () => plan('ban-set', { entries: v.bans.filter((x) => x.address !== b.address) }) }, 'Lift…') : '']));
  fill($('#vnever'), v.never_ban.map((b) => [b.address, b.comment,
    may('settings') ? el('button', { class: 'btn sm', onclick: () => plan('never-ban-set', { entries: v.never_ban.filter((x) => x.address !== b.address) }) }, 'Remove…') : '']));
  VISIT.bans = v.bans;
  VISIT.never = v.never_ban;
};

$('#visitform').addEventListener('submit', (ev) => { ev.preventDefault(); loaders.visitors().catch((err) => say($('#banner'), err.message)); });
$('#banform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  plan('ban-set', { entries: [...(VISIT.bans || []), { address: f.address.value.trim(), comment: f.comment.value.trim() }] });
});
$('#neverform').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  plan('never-ban-set', { entries: [...(VISIT.never || []), { address: f.address.value.trim(), comment: f.comment.value.trim() }] });
});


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
  fill($('#portals'), Object.entries(s.portals || {}).map(([exit, p]) => [exit, p.portal || 'none', p.cookie_domain || '',
    may('settings') ? el('button', { class: 'btn sm', onclick: () => {
      fieldsEditor('Sign-in portal · ' + exit, [
        ['portal', 'Domain, such as auth.example.org (clear to remove)', p.portal]
      ], v => plan('login-set', {exit, portal:v.portal}));
    } }, 'Portal…') : '']));
  $('#loginusers').textContent = `${s.login_users || 0} people may sign in to resources.`;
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
  let who;
  try { who = await api('GET', '/api/whoami'); } catch (err) { showSignin(err); return; }
  try { await signedIn(who); } catch (_) { showSignin(); }
})();
