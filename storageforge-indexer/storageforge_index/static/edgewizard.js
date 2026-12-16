'use strict';
/* The edge, under Infrastructure: what the edge controller last reported (its nodes, alerts, findings and backups), and the wizard
   that sets it up as one change plan: 1 Placement, 2 Exits, 3 Sites, 4 Domains, 5 First resource, 6 Review. Adding hosts and removing it start
   from where things stand. An edge controller installed without this one is adopted with its address and a one-time admin token.
   Nothing here names a product: it is "the edge controller". Loaded after infraview.js; uses the shared helpers. DOM APIs only. */

const EW = { dlg: null, step: 0, cand: null, a: null, saved: null, busy: false };
const EW_STEPS = ['Placement', 'Exits', 'Sites', 'Domains', 'First resource', 'Review'];
const EW_LEVEL = { crit: 'st-failed', warn: 'st-warn', info: 'muted' };

function ewWhen(t) { return t ? fmtTime(t) : 'never'; }

async function edgeView(content) {
  const v = await getJSON('/api/edge');
  const kids = [text('p', 'Publish services of your sites through exits on the internet, behind a WAF and deny-by-default access rules. '
    + 'The edge controller manages them on its own page; this controller deploys it, keeps its backups and shows what it reports.', 'muted small')];
  const bar = el('div', { class: 'row wrap' });
  const may = can('plans.edit');
  if (!v.connection) {
    if (may) bar.append(button('Set up…', () => openEdgeWizard('setup'), 'btn pri'));
    if (can('security.manage')) bar.append(button('Adopt an existing install…', () => openEdgeAdopt(content), 'btn'));
    kids.push(bar, text('p', 'No edge controller is connected.', 'muted'));
    content.replaceChildren(...kids);
    return;
  }
  const c = v.connection;
  if (may) bar.append(button('Add hosts…', () => openEdgeWizard('add'), 'btn'), button('Move the edge controller…', () => openEdgeWizard('move'), 'btn'),
    button('Remove…', () => edgeRemove(content), 'btn danger'));
  bar.append(button('Read again', async () => { await postJSON('/api/edge/refresh', {}); await edgeView(content); }, 'btn'));
  kids.push(bar);
  kids.push(infTable(['Edge controller', 'Placed', 'Certificate (SHA-256)', 'Last read'], [[
    el('a', { href: c.url, target: '_blank', rel: 'noopener' }, c.url), `${c.how === 'adopted' ? 'adopted' : 'deployed'}${c.host ? ` on ${c.host}` : ''}`,
    el('span', { class: 'mono small' }, c.tls_sha256 || ''),
    v.status.ok === false ? text('span', `failed: ${v.status.error || ''}`, 'st-failed') : ewWhen(v.status.at)]]));
  if (c.cert_offered && can('security.manage')) {
    const sha = el('input', { class: 'mono', size: 70, 'aria-label': 'The new certificate\'s SHA-256, from tls show on the edge controller' });
    kids.push(el('div', { class: 'card stack', role: 'alert' },
      text('p', `The edge controller now presents another certificate (${c.cert_offered}). Nothing is sent to it until you compare it with \`tls show\` there and accept it.`, 'st-failed'),
      el('div', { class: 'row' }, sha, button('Accept it', async () => { await postJSON('/api/edge/certificate', { tls_sha256: sha.value }); await edgeView(content); }, 'btn'))));
  }
  if (v.findings.length) {
    kids.push(el('b', {}, 'Findings'));
    kids.push(infTable(['', 'About', 'What'], v.findings.map((f) => [text('span', f.level, EW_LEVEL[f.level] || ''), f.ref, `${f.title}. ${f.text}`])));
  }
  kids.push(el('b', {}, 'Nodes'));
  kids.push(v.nodes.length ? infTable(['Node', 'Kind', 'Host', 'Last pull', 'Bundle applied'], v.nodes.map((n) => [
    n.name, n.kind, (c.nodes_hosts || {})[n.name] || 'not matched to a host', ewWhen(n.last_pull), `${n.applied ?? '–'} of ${n.made ?? '–'}`]))
    : text('p', 'No node has joined yet.', 'muted small'));
  if (v.resources.length) {
    kids.push(el('b', {}, 'Resources'));
    kids.push(infTable(['Resource', 'Domain', 'Exit', 'Who', 'WAF'], v.resources.map((r) => [r.name, r.domain, ewExitsText(r),
      r.public && !r.sign_in ? text('span', 'everyone', 'st-failed') : r.sign_in ? 'after a sign-in' : r.serves ? 'some addresses' : 'nobody yet', r.waf])));
  }
  const b = v.last_backup;
  kids.push(el('b', {}, 'Backups'));
  kids.push(text('p', b ? (b.ok === false ? `The last nightly backup failed: ${b.error}` : `Newest ${ewWhen(b.at)}, ${b.size} bytes, encrypted. `)
    + `${v.backups.length} kept here, in the backups folder under edge/. Each opens with the edge controller's restore and the passphrase in the vault (edge-backup-passphrase).`
    : 'None yet: one is taken every night.', b && b.ok === false ? 'st-failed' : 'muted small'));
  content.replaceChildren(...kids);
}

async function edgeRemove(content) {
  if (!(await confirmDialog({ title: 'Plan the removal of the edge?', confirm: 'Plan the removal', danger: true,
    body: 'Every node\'s container and its forwards are taken off and the edge controller is stopped, after one last backup, which stays here. Nothing runs until you apply the plan in Changes.' }))) return;
  const r = await (await postJSON('/api/edge/plan', { remove: true })).json();
  content.prepend(ewSaved(r));
}

function ewSaved(r) {
  const plans = r.plans || [{ id: r.plan_id, name: 'the plan' }];
  const box = el('div', { class: 'card stack', role: 'status' },
    text('p', plans.length > 1
      ? `Saved ${plans.length} plans with ${r.tasks} step${r.tasks === 1 ? '' : 's'} in all. Check and apply them from Changes, in this order: each needs what the one before it made.`
      : `Saved a plan with ${r.tasks} step${r.tasks === 1 ? '' : 's'}. Check it and apply it from Changes.`, 'st-ok'),
    ...(r.notes || []).map((n) => text('p', n, 'muted small')));
  const row = el('div', { class: 'row wrap' });
  if (typeof loadChanges === 'function') {
    plans.forEach((p, i) => row.append(button(plans.length > 1 ? `${i + 1}. ${p.name}` : 'Open it in Changes',
      () => { if (EW.dlg) EW.dlg.close(); showTab('changes'); loadChanges(p.id); }, 'btn sm')));
  }
  box.append(row);
  return box;
}

// ── adopting an install made without this controller ────────────────
function openEdgeAdopt(content) {
  const dlg = el('dialog', { class: 'swdlg', 'aria-label': 'Adopt an edge controller' });
  const url = el('input', { name: 'url', placeholder: 'https://edge.example.net:8470', size: 40 });
  const sha = el('input', { name: 'sha', class: 'mono', size: 70 });
  const token = el('input', { name: 'token', class: 'mono', size: 70, autocomplete: 'off' });
  const seen = text('p', '', 'mono small');
  const msg = el('p', { role: 'status', class: 'muted small' });
  dlg.append(el('h2', {}, 'Adopt an edge controller'),
    text('p', 'For an edge controller installed by itself. Nothing is reinstalled and no node joins again: its nodes are matched to the hosts this controller knows by name.', 'muted small'),
    el('label', { class: 'field' }, 'Its address ', url),
    button('Show its certificate', async () => {
      try { seen.textContent = `It presents ${(await (await postJSON('/api/edge/offered', { url: url.value })).json()).tls_sha256}`; } catch (err) { seen.textContent = err.message; }
    }, 'btn sm'), seen,
    el('label', { class: 'field' }, 'The certificate\'s SHA-256, as `tls show` prints it there ', sha),
    el('label', { class: 'field' }, 'A one-time admin token (`admin token main` there) ', token), msg,
    el('div', { class: 'row' }, button('Adopt it', async () => {
      try {
        await postJSON('/api/edge/adopt', { url: url.value, token: token.value, tls_sha256: sha.value });
        token.value = ''; dlg.close(); dlg.remove(); await edgeView(content);
      } catch (err) { msg.textContent = err.message; msg.className = 'st-failed small'; }
    }, 'btn pri'), button('Close', () => { dlg.close(); dlg.remove(); }, 'btn')));
  document.body.append(dlg);
  dlg.showModal();
}

// ── the wizard ──────────────────────────────────────────────────────
// One dialog in the share wizard's frame: the steps along the top (any step already reached can be clicked), the step itself, what has
// been chosen so far beside it, and Back / Next at the bottom. Its answers and the plans they make are the same whatever the layout.
async function openEdgeWizard(mode = 'setup') {
  try { EW.cand = await getJSON('/api/edge/candidates'); } catch (err) { notify(err.message, 'error'); return; }
  const last = (EW.cand.state || {}).answers;
  EW.mode = mode;
  EW.step = 0;
  EW.far = 0;
  EW.saved = null;
  EW.a = last && mode !== 'setup' ? JSON.parse(JSON.stringify(last)) : {
    placement: 'exit', controller: { host: '', domain: '', port: 8470, bind: '', public_ok: false, main_host: '' }, exits: [], sites: [], domains: [], resource: null };
  // the page's address is the host's LAN address (or 127.0.0.1) unless a person types one: never every address by default
  EW.a.controller = { bind: '', public_ok: false, main_host: '', ...(EW.a.controller || {}) };
  const standbyOf = Object.fromEntries((EW.a.exits || []).filter((e) => e.host && e.standby_of).map((e) => [ewNode(e.host), e.standby_of]));
  EW.a.exits = (EW.a.exits || []).filter((e) => e.host).map((e) => ({ host: e.host, devices_port: e.devices_port || '',
    via: e.pve ? { pve: e.pve, iface: e.iface, public: e.public, guest: e.guest } : null }));
  if (EW.a.resource) EW.a.resource = { ...EW.a.resource, roles: ewRoles(EW.a.resource, standbyOf) };
  EW.a.sites = (EW.a.sites || []).map((s) => ({ host: s.host, allow: (s.allow || []).join(', ') }));
  EW.a.domains = (EW.a.domains || []).map((d) => ({ name: d.name, kind: d.kind, hosting: d.hosting === 'internal' ? 'manual' : d.hosting,
    exits: d.exits || [], wildcard: !!d.wildcard }));
  if (EW.dlg) EW.dlg.remove();
  EW.dlg = el('dialog', { class: 'swdlg ewdlg', 'aria-label': 'Set up the edge' });
  EW.dlg.addEventListener('cancel', (ev) => { ev.preventDefault(); EW.dlg.close(); });
  document.body.append(EW.dlg);
  EW.dlg.showModal();
  ewRender();
}

// to step i: back at once; forward only through the checks of each step on the way, stopping at the first that fails
function ewGo(i) {
  while (EW.step < i) {
    const why = ewCheck();
    if (why) { ewRender(); ewSay(why); return; }
    EW.step += 1;
  }
  EW.step = i;
  EW.far = Math.max(EW.far, i);
  ewRender();
}
function ewSay(why) { const m = $('#ewmsg'); if (m) { m.textContent = why; m.className = 'st-failed small grow'; } }

function ewRender() {
  const last = EW_STEPS.length - 1;
  const steps = el('ol', { class: 'swsteps', 'aria-label': 'Steps' }, ...EW_STEPS.map((t, i) => el('li', {
    class: i === EW.step ? 'cur' : i <= EW.far ? 'done' : '', 'aria-current': i === EW.step ? 'step' : 'false' },
  el('button', { type: 'button', disabled: i > EW.far, onclick: () => ewGo(i) }, text('b', String(i + 1)), t))));
  const body = el('section', { class: 'stack', id: 'ewbody' });
  [ewPlacement, ewExits, ewSites, ewDomains, ewResource, ewReview][EW.step](body);
  const side = el('aside', { id: 'ewside', class: 'stack' });
  ewSide(side);
  const next = EW.step < last
    ? el('button', { type: 'button', class: 'btn pri', onclick: () => ewGo(EW.step + 1) }, `Next: ${EW_STEPS[EW.step + 1]} →`)
    : EW.saved ? null : button('Save the plan', ewSave, 'btn pri');
  EW.dlg.replaceChildren(
    el('header', { class: 'row swhead' }, el('h2', {}, EW.mode === 'add' ? 'Add hosts to the edge' : EW.mode === 'move' ? 'Move the edge controller' : 'Set up the edge'),
      steps, el('span', { class: 'grow' }), button('Close', () => EW.dlg.close(), 'btn ghost sm')),
    el('div', { class: 'swbody' }, body, side),
    el('footer', { class: 'row swfoot' }, EW.step ? button('← Back', () => ewGo(EW.step - 1), 'btn ghost') : null,
      el('p', { id: 'ewmsg', role: 'status', class: 'small grow' }), next));
}

// what has been chosen so far, each part a link back to its step; on the last step, what saving does
function ewSide(side) {
  if (EW.step === EW_STEPS.length - 1) {
    side.append(el('h3', {}, 'What saving does'),
      text('p', 'It saves change plans: one, or up to four when this controller reaches the edge controller over the edge network. They put up the edge '
        + 'controller\'s container, Docker where it is missing, a one-time token per node into the vault, each exit and site container, the Proxmox VE '
        + 'forwards, and the exits\' addresses, domains and first resource.', 'small'),
      text('p', 'They are checked against the index like any plan. Nothing is installed until you apply them from Changes.', 'muted small'));
    return;
  }
  side.classList.add('sofar');            // on a narrow screen the step needs the room; the review shows the same
  side.append(el('h3', {}, 'So far'));
  const dl = el('dl', { class: 'ewfacts' });
  for (const [label, value, step] of ewRows()) {
    dl.append(el('dt', {}, el('button', { type: 'button', class: 'linkish', disabled: step > EW.far, onclick: () => ewGo(step) }, label)),
      el('dd', { class: value ? '' : 'muted' }, value || 'none yet'));
  }
  side.append(dl);
}

// the answers as [part, what, step], for the side panel and the review
function ewRows() {
  const a = EW.a;
  const c = a.controller;
  const place = { exit: 'on an exit', site: 'on a site host', beside: 'beside this controller' }[a.placement] || a.placement;
  const ctl = ewAdopted() ? `${EW.cand.state.connection.url} (adopted: left as it is)`
    : c.host ? `${c.host}, https://${c.domain || '…'}:${c.port || 8470} (${a.placement})` : `${place}, no host picked`;
  const r = a.resource;
  return [['Edge controller', ctl, 0],
    ['Exits', a.exits.map((e) => (e.host ? `${e.host}${e.via ? ` behind ${e.via.pve}` : ''}` : `a new guest ${e.via.new.hostname} on ${e.via.pve}`)).join('; '), 1],
    ['Sites', a.sites.map((s) => `${s.host}: allows ${s.allow || 'nothing yet'}`).join('; '), 2],
    ['Domains', a.domains.map((d) => `${d.name || '(no name)'} (${d.kind})${d.kind === 'internal' ? '' : d.hosting === 'exits'
      ? `: nameservers ${d.exits.map((x, i) => `ns${i + 1}.${d.name} (${x})`).join(', ') || 'none picked'}` : ': its DNS kept by hand'}`).join('; '), 3],
    ['First resource', r ? `${r.name || '(no name)'} at ${r.domain || '(no domain)'}, rule: ${r.rule}; exits: ${ewResourceAnswer(a).exits.map((x) => `${x.exit} (${x.role})`).join(', ') || 'none'}` : '', 4]];
}

function ewCheck() {
  const a = EW.a;
  if (EW.step === 0 && !ewAdopted()) {
    if (!a.controller.host) return 'Pick the host the edge controller runs on.';
    if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(a.controller.domain || '')) return 'The edge controller needs a domain name, such as edge.example.net.';
  }
  if (EW.step === 1 && !a.exits.length && !(EW.cand.state || {}).connected) return 'Pick at least one exit.';
  if (EW.step === 3) {
    for (const d of a.domains) {
      if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/i.test(d.name || '')) return 'Each domain needs its name, such as example.org.';
      if (d.kind === 'external' && d.hosting === 'exits' && !d.exits.length) return `Pick the exits that are ${d.name}'s nameservers.`;
    }
  }
  return '';
}

function ewAdopted() { return ((EW.cand.state || {}).connection || {}).how === 'adopted'; }

const EW_ROLES = [['active', 'active: in DNS while healthy'], ['standby', 'standby: in DNS only when no active exit is healthy'],
  ['drain', 'drain: kept configured, out of DNS'], ['', 'not on this exit']];
function ewNode(host) { return String(host || '').split('.')[0].toLowerCase(); }
// a resource's exits as {node: role}: as saved ([{exit, role}]), or from answers saved before several exits (its exit, and a standby of it)
function ewRoles(r, standbyOf = {}) {
  if (r.roles && typeof r.roles === 'object' && !Array.isArray(r.roles)) return { ...r.roles };
  if (Array.isArray(r.exits)) return Object.fromEntries(r.exits.map((x) => [x.exit, x.role || 'active']));
  if (r.exit) return { [r.exit]: 'active', ...Object.fromEntries(Object.entries(standbyOf).filter(([, of]) => of === r.exit).slice(0, 1).map(([n]) => [n, 'standby'])) };
  return {};
}
function ewExitsText(r) {
  const xs = (r.exits || []).map((x) => (x.role === 'active' ? x.exit : `${x.exit} (${x.role})`));
  return xs.join(', ') || r.exit || 'none';
}
function ewField(label, input) { return el('label', { class: 'field' }, `${label} `, input); }
function ewInput(obj, key, attrs = {}) {
  const i = el('input', { value: obj[key] ?? '', ...attrs });
  i.addEventListener('input', () => { obj[key] = attrs.type === 'number' ? (i.value ? Number(i.value) : '') : i.value; });
  return i;
}
function ewToggle(obj, key) {
  const i = el('input', { type: 'checkbox' });
  i.checked = !!obj[key];
  i.addEventListener('change', () => { obj[key] = i.checked; });
  return i;
}
function ewDefaultBind() {
  const h = (EW.cand.controller || []).find((x) => x.host === EW.a.controller.host);
  return (h && h.bind) || '127.0.0.1';
}
function ewSelect(obj, key, options, label) {
  const s = el('select', { 'aria-label': label }, ...options.map(([v, t]) => el('option', { value: v }, t)));
  s.value = obj[key] ?? '';
  s.addEventListener('change', () => { obj[key] = s.value; });
  return s;
}

function ewHint(s, cls = 'muted small') { return text('p', s, `ewhint ${cls}`); }
function ewCheckbox(obj, key, label) { return el('label', { class: 'check' }, ewToggle(obj, key), el('span', {}, label)); }

function ewPlacement(body) {
  const a = EW.a;
  if (EW.mode === 'move') {
    body.append(text('p', 'Moving the edge controller keeps its keys, nodes and resources: its backup (kept here every night) is restored on the new host '
      + 'by hand, its name pointed there, and it is adopted again (see the edge\'s documentation, "Moving the edge controller"). Picking another '
      + 'host here is refused until then.', 'st-warn small'));
  }
  if (ewAdopted()) {
    const c = EW.cand.state.connection;
    body.append(text('p', `The edge controller at ${c.url} was installed by hand and adopted. This wizard adds and removes its nodes and leaves its own container as it is.`, 'muted small'));
    return;
  }
  const names = { exit: 'On an exit', site: 'On a site host', beside: 'Beside this controller' };
  const choices = el('div', { class: 'ewchoices', role: 'radiogroup', 'aria-label': 'Where the edge controller runs' });
  for (const [k, says] of Object.entries(EW.cand.placements)) {
    const r = el('input', { type: 'radio', name: 'ewplace', value: k });
    r.checked = a.placement === k;
    r.addEventListener('change', () => { a.placement = k; ewRender(); });
    const said = says.replace(/^[^:]*:\s*/, '');
    const why = said.charAt(0).toUpperCase() + said.slice(1);            // the API's text starts with the choice's own name
    const cut = why.indexOf('. ');
    const lede = cut < 0 ? why : why.slice(0, cut + 1);
    const more = cut < 0 ? '' : why.slice(cut + 2);
    const card = el('label', { class: `ewchoice${r.checked ? ' on' : ''}` }, el('span', { class: 'row nowrap' }, r, el('b', {}, names[k] || k),
      k === 'exit' ? text('span', 'recommended', 'ewtag') : null), text('span', lede, 'small'));
    if (more && r.checked) card.append(text('span', more, 'muted small'));
    choices.append(card);
  }
  const hosts = EW.cand.controller.map((h) => [h.host, h.ok ? h.host : `${h.host} (${h.why.join('; ')})`]);
  const host = ewSelect(a.controller, 'host', [['', 'Pick a host'], ...hosts], 'The edge controller\'s host');
  for (const o of host.options) { const h = EW.cand.controller.find((x) => x.host === o.value); if (h && !h.ok) o.disabled = true; }
  host.addEventListener('change', () => ewRender());          // the address it is published on by default is that host's
  body.append(el('h3', {}, 'Where should the edge controller run?'), choices,
    el('div', { class: 'ewform' },
      field('Its host', host, 'grow'),
      field('Its name, for browsers and nodes', ewInput(a.controller, 'domain', { placeholder: 'edge.example.net' }), 'grow'),
      field('Port', ewInput(a.controller, 'port', { type: 'number', min: 1024, max: 65535 }), 'port')),
    el('h3', {}, 'Its management page'),
    el('div', { class: 'ewform' },
      field('Published on (address)', ewInput(a.controller, 'bind', { placeholder: ewDefaultBind() }), 'grow'),
      field('This controller runs on', ewSelect(a.controller, 'main_host', [['', 'Not one of these hosts, or on the same LAN'], ...EW.cand.controller.map((h) => [h.host, h.host])], 'The host this controller runs on'), 'grow')),
    ewHint(`Empty: ${ewDefaultBind()}, the host's LAN address, or 127.0.0.1 when it has none. From elsewhere, reach it from a device of an exit (edge-admin.edge.internal) once you turn that on on its page. When this controller cannot reach the page's address, it reaches it over the edge network: its host becomes a device of the exit, set up by a plan of its own.`),
    ewCheckbox(a.controller, 'public_ok', 'I want my management page on the internet'),
    ewHint('Only for a page on a public address. It stays behind the sign-in service with a second factor, and a warning stays here and on the edge controller for as long as it is.'),
    ewHint('Always: the page is behind its own sign-in with a second factor, its nodes\' API takes only signed requests, and this controller signs its own requests with its key and backs it up every night.', 'small ewnote'));
}

function ewHostRow(h, chosen, toggle, extra) {
  const cb = el('input', { type: 'checkbox', value: h.host, 'aria-describedby': `ewwhy-${h.host}` });
  cb.checked = !!chosen;
  cb.disabled = !h.ok && !(chosen && chosen.via);
  cb.addEventListener('change', () => toggle(cb.checked));
  const addr = (h.public && h.public.length ? h.public : h.private || []).join(', ');
  const row = el('div', { class: `ewhost${chosen ? ' on' : ''}${cb.disabled ? ' off' : ''}` },
    el('label', { class: 'row nowrap' }, cb, el('b', {}, h.host), addr ? text('span', addr, 'mono small muted') : null),
    h.needs_docker && h.ok ? text('span', extra || 'Docker is installed first', 'ewtag') : el('span'));
  const why = el('p', { id: `ewwhy-${h.host}`, class: 'small ewwhy' }, h.why.join('; '));
  why.hidden = !h.why.length;
  row.append(why);
  return row;
}

function ewExits(body) {
  const a = EW.a;
  body.append(el('h3', {}, 'Which hosts are exits?'),
    ewHint(`An exit is a host on the internet that serves your sites' services. It needs a public address, tcp 80 and 443 and udp ${EW.cand.wg_port} (the edge network) free, and a supported distribution.`));
  const list = el('div', { class: 'ewhosts', role: 'group', 'aria-label': 'Exits' });
  const ordered = [...EW.cand.exits].sort((x, y) => Number(y.ok) - Number(x.ok));
  for (const h of ordered) {
    const chosen = a.exits.find((e) => e.host === h.host);
    const row = ewHostRow(h, chosen, (on) => {
      if (on) a.exits.push({ host: h.host, devices_port: '', via: null }); else a.exits = a.exits.filter((e) => e.host !== h.host);
      ewRender();
    });
    if (chosen) row.append(el('div', { class: 'ewsub' }, field('Remote devices\' port (udp, optional)', ewInput(chosen, 'devices_port', { type: 'number', placeholder: '51821' }), 'grow')));
    list.append(row);
  }
  if (!ordered.length) list.append(ewHint('No host has been scanned yet. Scan a host with a public address first.'));
  body.append(list);
  if (!EW.cand.proxmox.length) return;
  const vias = a.exits.filter((e) => e.via);
  const box = el('details', { class: 'ewmore', open: vias.length > 0 }, el('summary', {}, 'Or: an exit in a guest behind a Proxmox VE host\'s public address'));
  for (const p of EW.cand.proxmox) {
    const guestHosts = EW.cand.exits.filter((h) => h.host !== p.host && h.scanned).map((h) => [h.host, h.host]);
    const pick = { guest_host: '', iface: 'vmbr0', public: p.public[0] || '', new_name: '', kind: 'vm', storage: 'local-lvm', ip: '', gateway: '' };
    const add = button('Use this guest', () => {
      if (!pick.guest_host) return;
      a.exits = a.exits.filter((e) => e.host !== pick.guest_host);
      a.exits.push({ host: pick.guest_host, devices_port: '', via: { pve: p.host, iface: pick.iface, public: pick.public, guest: '' } });
      ewRender();
    }, 'btn sm');
    const make = button('Make a new Debian 13 guest', () => {
      if (!pick.new_name) return;
      a.exits.push({ host: '', via: { pve: p.host, new: { kind: pick.kind, hostname: pick.new_name, storage: pick.storage, ip: pick.ip || 'dhcp', gateway: pick.gateway } } });
      ewRender();
    }, 'btn sm');
    box.append(el('div', { class: 'card stack' }, el('b', {}, `${p.host} (${p.public.join(', ')})`),
      ewHint(`Forwards tcp 80 and 443 and udp ${EW.cand.wg_port} to the guest (and its remote devices' port, when it has one), never 22 or 8006 and never the edge controller's page, with a rollback timer.`),
      el('div', { class: 'ewform' }, field('A scanned guest', ewSelect(pick, 'guest_host', [['', 'Pick one'], ...guestHosts], 'Guest'), 'grow'),
        field('Public interface', ewInput(pick, 'iface'), 'grow'), field('Public address', ewInput(pick, 'public'), 'grow'), el('div', { class: 'ewbtn' }, add)),
      el('div', { class: 'ewform' }, field('Or a new one, named', ewInput(pick, 'new_name', { placeholder: 'exit1' }), 'grow'),
        field('As', ewSelect(pick, 'kind', [['vm', 'a VM'], ['lxc', 'an LXC container']], 'Kind'), 'grow'), field('Storage', ewInput(pick, 'storage'), 'grow'),
        field('Address/prefix', ewInput(pick, 'ip', { placeholder: '10.10.10.20/24' }), 'grow'), field('Gateway', ewInput(pick, 'gateway', { placeholder: '10.10.10.1' }), 'grow'),
        el('div', { class: 'ewbtn' }, make))));
  }
  if (vias.length) box.append(infTable(['Exit', 'Behind', ''], vias.map((e) => [e.host || `new: ${e.via.new.hostname}`, e.via.pve,
    button('Remove', () => { a.exits = a.exits.filter((x) => x !== e); ewRender(); }, 'btn sm')])));
  body.append(box);
}

function ewSites(body) {
  const a = EW.a;
  body.append(el('h3', {}, 'Which hosts are sites?'),
    ewHint('A site is a host at home or in the office whose services you publish. It runs a connector that calls out to the exits, so it opens no port. Its allow list is what resources may point at there: address:port, or address:port/udp.'));
  const list = el('div', { class: 'ewhosts', role: 'group', 'aria-label': 'Sites' });
  for (const h of [...EW.cand.sites].sort((x, y) => Number(y.ok) - Number(x.ok))) {
    const chosen = a.sites.find((s) => s.host === h.host);
    const row = ewHostRow(h, chosen, (on) => {
      if (on) a.sites.push({ host: h.host, allow: '' }); else a.sites = a.sites.filter((s) => s.host !== h.host);
      ewRender();
    }, 'The Toolbox\'s Docker install runs first');
    if (chosen) row.append(el('div', { class: 'ewsub' }, field('Allows', ewInput(chosen, 'allow', { placeholder: `${h.private[0] || '192.168.1.10'}:443` }), 'grow')));
    list.append(row);
  }
  body.append(list);
}

const ewExitNames = () => EW.a.exits.filter((e) => e.host).map((e) => e.host.split('.')[0].toLowerCase());

function ewDomains(body) {
  const a = EW.a;
  body.append(el('h3', {}, 'Domains (optional)'),
    ewHint('Each domain keeps its records on the edge controller, as plain records you can edit, import and export. External domains are on the internet, with the exits as their nameservers or their DNS kept where it is; internal ones are for private networks only.'),
    ewHint('A domain whose DNS is at a provider (deSEC, Hetzner, Cloudflare and others) is added on the edge controller\'s page instead: its token is typed and sealed there and never passes through a plan here.'));
  for (const d of a.domains) {
    const row = el('div', { class: 'card stack', 'aria-label': `Domain ${d.name || ''}` });
    const kind = ewSelect(d, 'kind', [['external', 'external: on the internet'], ['internal', 'internal: private networks only']], 'Kind');
    kind.addEventListener('change', () => ewRender());
    const fields = el('div', { class: 'ewform' }, field('Domain', ewInput(d, 'name', { placeholder: 'example.org' }), 'grow'), field('Kind', kind, 'grow'));
    row.append(el('div', { class: 'row nowrap start ewtop' }, fields,
      button('Remove', () => { a.domains = a.domains.filter((x) => x !== d); ewRender(); }, 'btn ghost sm')));
    if (d.kind === 'external') {
      const hosting = ewSelect(d, 'hosting', [['exits', 'the exits are its nameservers'], ['manual', 'its DNS stays where it is (by hand)']], 'Where its DNS lives');
      hosting.addEventListener('change', () => ewRender());
      fields.append(field('Where its DNS lives', hosting, 'grow'));
      if (d.hosting === 'exits') {
        const names = ewExitNames();
        const boxes = names.map((x) => {
          const cb = el('input', { type: 'checkbox', value: x, 'aria-label': `Nameserver ${x}` });
          cb.checked = d.exits.includes(x);
          cb.addEventListener('change', () => { d.exits = cb.checked ? [...d.exits, x] : d.exits.filter((y) => y !== x); ewRender(); });
          return el('label', { class: 'check ewchip' }, cb, el('span', {}, x), d.exits.includes(x) ? text('span', ` as ns${d.exits.indexOf(x) + 1}.${d.name || 'the domain'}`, 'muted') : '');
        });
        row.append(el('div', { class: 'stack' }, text('span', 'Its nameservers', 'small muted'),
          names.length ? el('div', { class: 'row wrap' }, ...boxes) : ewHint('Pick an exit first.')));
        if (d.exits.length === 1) row.append(text('p', 'One nameserver only: registries ask for two. Pick a second exit, or add an external secondary on the edge controller\'s page.', 'st-warn small'));
        row.append(ewHint('Each exit that is a nameserver publishes port 53 (udp and tcp); behind a Proxmox VE host, 53 is forwarded to it too.'));
      }
    }
    const wc = ewToggle(d, 'wildcard');
    wc.setAttribute('aria-label', 'Wildcard certificate');
    row.append(el('label', { class: 'check' }, wc, el('span', {}, `A wildcard certificate (*.${d.name || 'domain'}), proved over DNS`)));
    body.append(row);
  }
  body.append(el('div', { class: 'row' }, button('+ Add a domain', () => { a.domains.push({ name: '', kind: 'external', hosting: 'exits', exits: [], wildcard: false }); ewRender(); }, 'btn sm')));
}

function ewResource(body) {
  const a = EW.a;
  const on = el('input', { type: 'checkbox' });
  on.checked = !!a.resource;
  on.addEventListener('change', () => { a.resource = on.checked ? { name: '', domain: '', roles: {}, site: '', address: '', port: '', rule: 'none', sources: '' } : null; ewRender(); });
  body.append(el('h3', {}, 'A first resource (optional)'),
    ewHint('A resource is one service of a site, published on a name through the exits. More can be added later on the edge controller\'s page.'),
    el('label', { class: 'check' }, on, el('span', {}, 'Publish a first resource now (optional)')));
  if (!a.resource) return;
  const r = a.resource;
  const sites = a.sites.map((s) => [s.host.split('.')[0].toLowerCase(), s.host]);
  r.roles = ewRoles(r);
  const exitRows = a.exits.filter((e) => e.host).map((e) => {
    const n = ewNode(e.host);
    if (!(n in r.roles)) r.roles[n] = 'active';
    return field(`${n} (${e.host})`, ewSelect(r.roles, n, EW_ROLES, `Role on exit ${n}`), 'grow');
  });
  const rule = ewSelect(r, 'rule', [['none', 'nobody yet (add a rule later)'], ['public', 'everyone (behind the WAF)'], ['addresses', 'these addresses']], 'Rule');
  rule.addEventListener('change', () => ewRender());
  const who = el('div', { class: 'ewform' }, field('Who may reach it', rule, 'grow'));
  if (r.rule === 'addresses') who.append(field('Addresses', ewInput(r, 'sources', { placeholder: '198.51.100.0/24' }), 'grow'));
  body.append(el('div', { class: 'card stack' },
    el('div', { class: 'ewform' }, field('Name', ewInput(r, 'name', { placeholder: 'files' }), 'grow'), field('Domain', ewInput(r, 'domain', { placeholder: 'files.example.org' }), 'grow')),
    el('div', { class: 'ewform' }, field('Site', ewSelect(r, 'site', [['', '(none yet)'], ...sites], 'Site'), 'grow'),
      field('Address', ewInput(r, 'address', { placeholder: '192.168.1.10' }), 'grow'), field('Port', ewInput(r, 'port', { type: 'number', placeholder: '443' }), 'port')),
    who,
    ewHint(r.rule === 'none' ? 'With no rule it serves nobody: access is deny by default. Sign-in rules are set on the edge controller\'s page, with its portal.'
      : r.rule === 'public' ? 'Anyone on the internet can reach it, through the WAF.' : 'Only these addresses can reach it, through the WAF.', r.rule === 'public' ? 'st-warn small' : 'muted small')),
  el('h3', {}, 'Its exits'),
  el('div', { class: 'card stack' }, exitRows.length ? el('div', { class: 'ewform' }, ...exitRows) : ewHint('Pick an exit first.'),
    ewHint('Every exit it is on gets its configuration, certificate, WAF and access rules. Its DNS records hold the healthy active exits, else the healthy standbys, and are never left empty. An exit in a guest made by this plan is added to it later, on the edge controller\'s page.')));
}

function ewAnswers() {
  const a = EW.a;
  return {
    placement: a.placement, controller: { ...a.controller, port: Number(a.controller.port) || 8470 },
    exits: a.exits.map((e) => ({ host: e.host || undefined, devices_port: e.devices_port || undefined, via: e.via || undefined })),
    sites: a.sites.map((s) => ({ host: s.host, allow: String(s.allow || '').split(/[\s,]+/).filter(Boolean) })),
    domains: a.domains.map((d) => ({ name: d.name.trim().toLowerCase(), kind: d.kind, hosting: d.kind === 'internal' ? 'internal' : d.hosting,
      exits: d.kind === 'external' && d.hosting === 'exits' ? d.exits : [], wildcard: d.wildcard })),
    resource: a.resource ? { ...ewResourceAnswer(a), port: Number(a.resource.port) || undefined, sources: String(a.resource.sources || '').split(/[\s,]+/).filter(Boolean) } : null,
  };
}

function ewResourceAnswer(a) {
  const { roles, exit, ...rest } = a.resource;
  const here = a.exits.filter((e) => e.host).map((e) => ewNode(e.host));
  const exits = here.filter((n) => (roles || {})[n] !== '').map((n) => ({ exit: n, role: (roles || {})[n] || 'active' }));
  return { ...rest, exits };
}

function ewReview(body) {
  body.append(el('h3', {}, 'Check and save'));
  const dl = el('dl', { class: 'ewfacts ewreview' });
  for (const [label, value, step] of ewRows()) {
    dl.append(el('dt', {}, label), el('dd', { class: value ? '' : 'muted' }, value || 'none',
      ' ', el('button', { type: 'button', class: 'linkish small', onclick: () => ewGo(step) }, 'Change')));
  }
  const out = el('div', { id: 'ewsaved' });
  if (EW.saved) out.append(ewSaved(EW.saved));
  body.append(dl, out);
}

async function ewSave() {
  const out = $('#ewsaved');
  try {
    EW.saved = await (await postJSON('/api/edge/plan', { answers: ewAnswers() })).json();
    ewRender();
  } catch (err) { if (out) out.replaceChildren(text('p', err.message, 'st-failed')); }
}
