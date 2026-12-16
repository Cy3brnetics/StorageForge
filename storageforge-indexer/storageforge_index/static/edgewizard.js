'use strict';
/* The edge, under Infrastructure: what the edge controller last reported (its nodes, alerts, findings and backups), and the wizard
   that sets it up as change plans: 1 Placement, 2 Your sign-in, 3 Exits, 4 Sites, 5 Domains, 6 First resource, 7 Review, then a
   Finish setup list that follows the plans and what is left to do by hand (shown on the Edge tab too until everything is done).
   Adding hosts and removing it start from where things stand. An edge controller installed without this one is adopted with its
   address and a one-time admin token. Nothing here names a product: it is "the edge controller". Loaded after infraview.js; uses the
   shared helpers. DOM APIs only. The first admin's password stays in the wizard's own state until Save the plan sends it once (to the
   vault, on the server) and is wiped from it then, or when the wizard is closed; it is never shown back. */

const EW = { dlg: null, step: 0, cand: null, a: null, saved: null, busy: false, pwStored: false, follow: {}, last: {} };
const EW_PARTS = [['place', 'Placement'], ['signin', 'Your sign-in'], ['exits', 'Exits'], ['sites', 'Sites'], ['domains', 'Domains'],
  ['resource', 'First resource'], ['review', 'Review']];
const EW_LEVEL = { crit: 'st-failed', warn: 'st-warn', info: 'muted' };
const EW_POLL_MS = window.SF_EDGE_POLL_MS || 5000;          // the Finish setup list asks again this often while it is on screen

function ewWhen(t) { return t ? fmtTime(t) : 'never'; }
function ewCap(s) { s = String(s || ''); return s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? '' : '.'); }

async function edgeView(content) {
  const [v, st] = await Promise.all([getJSON('/api/edge'), getJSON('/api/edge/setup-status').catch(() => null)]);
  const kids = [text('p', 'Publish services of your sites through exits on the internet, behind a WAF and deny-by-default access rules. '
    + 'The edge controller manages them on its own page; this controller deploys it, keeps its backups and shows what it reports.', 'muted small')];
  const bar = el('div', { class: 'row wrap' });
  const may = can('plans.edit');
  // the Finish setup list, until everything on it is done: it follows the plans and the edge controller by itself while it is shown
  const finish = st && st.active && !st.done ? ewFinish('tab', st, null) : null;
  if (!v.connection) {
    if (may) bar.append(button('Set up…', () => openEdgeWizard('setup', content), 'btn pri'));
    if (can('security.manage')) bar.append(button('Adopt an existing install…', () => openEdgeAdopt(content), 'btn'));
    kids.push(bar, finish || text('p', 'No edge controller is connected.', 'muted'));
    content.replaceChildren(...kids);
    return;
  }
  const c = v.connection;
  if (may) bar.append(button('Add hosts…', () => openEdgeWizard('add', content), 'btn'), button('Move the edge controller…', () => openEdgeWizard('move', content), 'btn'),
    button('Remove…', () => edgeRemove(content), 'btn danger'));
  bar.append(button('Read again', async () => { await postJSON('/api/edge/refresh', {}); await edgeView(content); }, 'btn'));
  kids.push(bar);
  if (finish) kids.push(finish);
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

function ewOpenPlan(id) { if (EW.dlg) EW.dlg.close(); showTab('changes'); loadChanges(id); }

function ewSavedText(r) {
  const n = (r.plans || []).length || 1;
  return n > 1
    ? `Saved ${n} plans with ${r.tasks} step${r.tasks === 1 ? '' : 's'} in all. Check and apply them from Changes, in this order: each needs what the one before it made.`
    : `Saved a plan with ${r.tasks} step${r.tasks === 1 ? '' : 's'}. Check it and apply it from Changes.`;
}

// what a save made, with a button per plan (in the order to apply them): for removal and a new guest, which have no Finish setup list
function ewSaved(r) {
  const plans = r.plans || [{ id: r.plan_id, name: 'the plan' }];
  const box = el('div', { class: 'card stack', role: 'status' }, text('p', ewSavedText(r), 'st-ok'),
    ...(r.notes || []).map((n) => text('p', n, 'muted small')));
  const row = el('div', { class: 'row wrap' });
  if (typeof loadChanges === 'function') {
    plans.forEach((p, i) => row.append(button(plans.length > 1 ? `${i + 1}. ${p.name}` : 'Open it in Changes', () => ewOpenPlan(p.id), 'btn sm')));
  }
  box.append(row);
  return box;
}

// ── Finish setup ────────────────────────────────────────────────────
// What is left after Save the plan, from GET /api/edge/setup-status (edgesetup.py): asked again every few seconds while the list is on
// screen (the wizard open, the Edge tab shown, the browser tab visible), never while it is not. Plans are applied in Changes only.
const EW_BADGE = { done: ['Done', 'ewst done'], waiting: ['Waiting', 'ewst waiting'], action: ['To do', 'ewst action'], unknown: ['Not known yet', 'ewst unknown'] };
const EW_PLAN_STATE = { 'not-applied': 'not applied', running: 'running', done: 'done', failed: 'failed', cancelled: 'cancelled',
  incomplete: 'steps left for you', interrupted: 'cut short', missing: 'not in Changes', checking: 'checking…' };

function ewFinish(where, first, saved) {
  const box = el('section', { class: 'ewfinish stack', 'aria-label': 'Finish setup', id: where === 'dlg' ? 'ewfinish' : 'ewfinishtab' });
  let drawn;
  // redrawn only when what it shows changed (force: after a click here), and never under a selection being made in it; the control
  // that had the focus (data-k) gets it back, and a Details opened stays open, so a keyboard or a selection is not thrown out
  const draw = (st, force) => {
    const sig = JSON.stringify(st || null);
    if (!force && sig === drawn) return;
    const sel = window.getSelection ? window.getSelection() : null;
    if (!force && sel && !sel.isCollapsed && box.contains(sel.anchorNode)) return;
    const act = document.activeElement;
    const focused = act && box.contains(act) ? act.getAttribute('data-k') : null;
    const open = [...box.querySelectorAll('details[data-k][open]')].map((d) => d.getAttribute('data-k'));
    EW.last[where] = st;
    drawn = sig;
    box.replaceChildren(...ewFinishKids(st, saved, draw));
    const find = (k) => [...box.querySelectorAll('[data-k]')].find((x) => x.getAttribute('data-k') === k);
    for (const k of open) { const d = find(k); if (d) d.open = true; }
    if (focused) { const f = find(focused); if (f) f.focus(); }
  };
  draw(first);
  ewFollow(where, box, draw);
  return box;
}

function ewFollow(where, box, draw) {
  clearTimeout(EW.follow[where]);
  // gone (replaced), or in a dialog that was closed: its timer stops (a dialog opened again draws a new list)
  const over = () => { const d = box.closest('dialog'); return !box.isConnected || (d && !d.open); };
  const tick = async () => {
    if (over()) return;
    // not on screen: the browser tab hidden, the dialog closed, another tab shown, or (for the Edge tab's copy) the wizard open over it
    const shown = !document.hidden && box.getClientRects().length > 0 && !(where === 'tab' && EW.dlg && EW.dlg.open);
    if (shown) {
      try { const st = await getJSON('/api/edge/setup-status'); if (box.isConnected) draw(st); } catch { /* asked again next time */ }
    }
    if (!over()) EW.follow[where] = setTimeout(tick, EW_POLL_MS);      // checked after the ask: the dialog may have closed meanwhile
  };
  EW.follow[where] = setTimeout(tick, EW.last[where] ? EW_POLL_MS : 0);
}

function ewFinishKids(st, saved, draw) {
  const items = st && st.active ? st.items : [];
  const done = items.filter((i) => i.status === 'done').length;
  const head = el('div', { class: 'row nowrap ewfinhead' }, el('h3', {}, 'Finish setup'),
    st && st.active ? text('span', st.done ? 'everything is done' : `${done} of ${items.length} done`, st.done ? 'ewst done' : 'ewtag') : null,
    el('span', { class: 'grow' }));
  const at = st && st.active && !st.done ? text('p', st.status_at ? `The edge controller last reported ${ewWhen(st.status_at)}. This list follows it by itself.`
    : 'The edge controller has not reported yet. This list follows it by itself.', 'muted small ewfinat') : null;
  if (!st || !st.active) {
    // just saved, before the first answer: the plans as the save gave them
    const plans = (saved && saved.plans) || [];
    return [head, plans.length ? el('ol', { class: 'ewitems' }, el('li', { class: 'ewitem' }, ewItemHead({ status: 'unknown', title: 'Apply the plans in order', markable: false }),
      el('ol', { class: 'ewplans' }, ...plans.map((p, i) => ewPlanRow({ ...p, order: i + 1, state: 'checking' })))))
      : text('p', 'Nothing to finish: no edge plan is saved.', 'muted small')];
  }
  if (st.done) return [head, text('p', 'Every item is done. The edge controller\'s page is where resources, sites and rules are added from now on.', 'small')];
  return [head, at, el('ol', { class: 'ewitems' }, ...items.map((i) => ewItem(i, draw)))];
}

function ewItemHead(i, draw) {
  const [label, cls] = EW_BADGE[i.status] || EW_BADGE.unknown;
  const row = el('div', { class: 'row nowrap ewitemhead' }, text('span', label, cls), el('b', {}, i.title), el('span', { class: 'grow' }));
  // not while it waits on something this controller follows (a plan, an exit): there is nothing to do by hand yet
  if (i.markable && draw && can('plans.edit') && ((i.status !== 'done' && i.status !== 'waiting') || i.marked)) {
    const now = !(i.status === 'done');
    row.append(ewKeyed(button(now ? 'Mark done' : 'Not done yet', async () => {
      try { draw(await (await postJSON('/api/edge/setup-status/mark', { item: i.id, done: now })).json(), true); } catch (err) { notify(err.message, 'error'); }
    }, 'btn ghost sm'), `mark:${i.id}`, `${now ? 'Mark done' : 'Not done yet'}: ${i.title}`));
  }
  return row;
}

function ewItem(i, draw) {
  const li = el('li', { class: `ewitem ${i.status}`, 'data-item': i.id }, ewItemHead(i, draw));
  if (i.text) li.append(text('p', i.text, 'small ewitemtext'));
  const more = { plans: ewPlansPart, exits: ewExitsPart, registrar: ewRegistrarPart, dns: ewDnsPart, page: ewPagePart, followup: ewFollowupPart,
    resource: ewResourcePart }[i.id];
  // what is done folds away under Details (the plans stay listed with their state): still there to read again
  const parts = more ? [].concat(more(i, draw)).filter(Boolean) : [];
  if (!parts.length) return li;
  if (i.status !== 'done' || i.id === 'plans' || i.id === 'followup') li.append(...parts);
  else li.append(el('details', { class: 'ewmore', 'data-k': `more:${i.id}` }, ewKeyed(el('summary', {}, 'Details'), `sum:${i.id}`), ...parts));
  return li;
}

// a control of the Finish setup list: its key (to get the focus back after a redraw) and, when given, a name that says what it acts on
function ewKeyed(node, key, label) {
  node.setAttribute('data-k', key);
  if (label) node.setAttribute('aria-label', label);
  return node;
}

function ewPlanRow(p) {
  const st = p.state || 'not-applied';
  const cls = { done: 'ewst done', running: 'ewst waiting', failed: 'ewst failed', cancelled: 'ewst failed', interrupted: 'ewst failed',
    missing: 'ewst failed', incomplete: 'ewst action', checking: 'ewst unknown' }[st] || 'ewst action';
  return el('li', { class: 'ewplan' }, el('b', {}, `${p.order}. ${p.name}`), text('span', EW_PLAN_STATE[st] || st, cls),
    el('span', { class: 'grow' }),
    typeof loadChanges === 'function' && st !== 'missing' ? ewKeyed(button('Open in Changes', () => ewOpenPlan(p.id), 'btn sm'), `open:${p.id}`,
      `Open plan ${p.order}, ${p.name}, in Changes`) : null,
    p.text && st !== 'done' && st !== 'not-applied' && st !== 'checking' ? text('span', p.text, 'small muted ewplantext') : null);
}

function ewPlansPart(i) {
  const ps = i.plans || [];
  return ps.length ? el('ol', { class: 'ewplans' }, ...ps.map(ewPlanRow)) : null;
}

function ewFollowupPart(i) { return i.plan ? el('ol', { class: 'ewplans' }, ewPlanRow(i.plan)) : null; }

// a table with its columns (infTable stacks each row, for the narrow side panels): for the wizard's body and the Finish setup list
function ewTable(heads, rows, label) {
  return el('div', { class: 'ewtablewrap' }, el('table', { class: 'ewtable', 'aria-label': label || null },
    el('thead', {}, el('tr', {}, ...heads.map((h) => text('th', h)))),
    el('tbody', {}, ...rows.map((r) => el('tr', {}, ...r.map((c) => el('td', {}, c instanceof Node ? c : String(c ?? ''))))))));
}

function ewExitsPart(i) {
  if (!(i.exits || []).length) return null;
  return ewTable(['Exit', 'Host', 'Address', 'Joined', 'Last pull'], i.exits.map((x) => [x.name, x.host, el('span', { class: 'mono' }, x.address || '–'),
    x.joined ? text('span', 'joined', 'st-ok') : text('span', 'not yet', 'muted'), x.joined ? ewWhen(x.last_pull) : '–']));
}

// a record to copy: shown whole in a read-only box (a click selects it, for a browser that refuses the clipboard) with a Copy button
function ewCopy(s, what = 'Copied') {
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(s).then(() => toast(`${what}: ${s}`), () => copyText(s, what));
  else copyText(s, what);
}
function ewRecord(textOf, label, extra) {
  const box = el('input', { class: 'mono', readonly: true, 'aria-label': label, size: Math.min(Math.max(textOf.length, 20), 64) });
  box.value = textOf;
  box.addEventListener('focus', () => box.select());
  return el('div', { class: 'ewrec' }, ewKeyed(box, `rec:${label}`), ewKeyed(button('Copy', () => ewCopy(textOf), 'btn sm'), `copy:${label}`, `Copy ${label}`), extra || null);
}

// [name, exit] of a domain's nameservers, as the edge controller makes them: ns1 ... one per exit, and one exit is ns2 as well.
function ewNameservers(d) {
  const z = d.name || 'the domain';
  const out = d.exits.map((x, i) => [`ns${i + 1}.${z}`, x]);
  if (d.exits.length === 1) out.push([`ns2.${z}`, d.exits[0]]);
  return out;
}

function ewRegistrarPart(i) {
  return (i.domains || []).map((d) => {
    const part = el('div', { class: 'ewrecs stack', 'aria-label': `Registrar records of ${d.name}` }, el('b', {}, d.name),
      text('span', 'Nameservers', 'small muted'), ...d.nameservers.map((r) => ewRecord(r.text, `Nameserver record ${r.value}`)),
      text('span', 'Glue (the nameservers\' addresses)', 'small muted'),
      ...d.glue.map((r) => (r.text ? ewRecord(r.text, `Glue of ${r.name}`, text('span', `exit ${r.exit}`, 'muted small'))
        : text('p', `${r.name}: exit ${r.exit} has no address in the plan yet.`, 'st-warn small'))),
      text('span', 'DS (DNSSEC)', 'small muted'),
      ...(d.ds ? d.ds.map((x, k) => ewRecord(x, `DS record ${k + 1} of ${d.name}`)) : [text('p', d.ds_text || 'Not reported yet.', 'muted small ewhint')]));
    if (d.one_server) part.append(text('p', d.one_server, 'st-warn small'));
    return part;
  });
}

function ewDnsPart(i) {
  return el('div', { class: 'ewrecs stack' }, ...(i.records || []).map((r) => ewRecord(r.text, `Record ${r.text}`,
    text('span', `${r.where === 'lan' ? 'on the LAN' : 'public'}, ${r.of}`, 'muted small'))));
}

function ewPagePart(i) {
  const dl = el('dl', { class: 'ewfacts' });
  const add = (k, v) => { if (v) dl.append(el('dt', {}, k), el('dd', {}, v)); };
  add('Its page', i.url ? ewKeyed(el('a', { href: i.url, target: '_blank', rel: 'noopener' }, i.url), 'page') : null);
  if (i.admin_url && i.admin_url !== i.url) add('From this controller', el('span', { class: 'mono' }, i.admin_url));
  add('Certificate (SHA-256)', i.tls_sha256 ? el('span', { class: 'ewsha' }, el('span', { class: 'mono small' }, i.tls_sha256),
    ewKeyed(button('Copy', () => ewCopy(i.tls_sha256, 'Copied the SHA-256'), 'btn ghost sm'), 'copy:sha', 'Copy the certificate\'s SHA-256')) : text('span', 'pinned once its plan has run', 'muted'));
  add('Sign in as', i.first_admin ? `${i.first_admin}${i.first_admin_made ? '' : ' (made when the edge controller\'s plan runs)'}` : 'an admin of its sign-in service');
  const code = i.code || {};
  add('Second factor', el('div', { class: 'stack ewcode' }, text('span', code.text || '', 'small'),
    code.command ? el('div', { class: 'ewrec' }, el('code', { class: 'ewcmd mono small' }, code.command), ewKeyed(button('Copy', () => ewCopy(code.command, 'Copied the command'), 'btn sm'), 'copy:cmd',
      'Copy the command that prints the one-time code')) : null,
    code.host ? text('span', `Run it on ${code.host}, as root.`, 'muted small') : null));
  return dl;
}

function ewResourcePart(i, draw) {
  const out = [];
  const rep = i.reported;
  if (rep) {
    out.push(text('p', `The edge controller has it${rep.exits && rep.exits.length ? `, on ${ewExitsText(rep)}` : ''}: ${rep.public && !rep.sign_in ? 'open to everyone'
      : rep.sign_in ? 'after a sign-in' : 'for the addresses of its rule'}.`, 'muted small'));
  }
  if (i.check && i.check.at) out.push(text('p', `Checked ${ewWhen(i.check.at)}${i.check.by ? ` by ${i.check.by}` : ''}.`, 'muted small'));
  if (i.can_check && can('scans.run')) {
    out.push(el('div', { class: 'row' }, ewKeyed(button('Check now', async () => {
      try { draw(await (await postJSON('/api/edge/setup-status/check', {})).json(), true); } catch (err) { notify(err.message, 'error'); }
    }, 'btn sm'), 'check', `Check now whether ${(i.resource || {}).domain || 'the first resource'} answers`)));
  }
  return out;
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
// Your sign-in is a step only while the edge controller is to be made here: not for an adopted one, nor once one runs.
function ewAsksAdmin() { return !ewAdopted() && !(EW.cand.state || {}).connected; }
function ewSteps() { return EW_PARTS.filter(([k]) => k !== 'signin' || ewAsksAdmin()); }
function ewKey(i = EW.step) { return (ewSteps()[i] || [])[0]; }
function ewIdx(key) { return ewSteps().findIndex(([k]) => k === key); }

// content: the Edge tab it was opened from, drawn again when the wizard closes (a save gives it its Finish setup list)
async function openEdgeWizard(mode = 'setup', content = null) {
  try { EW.cand = await getJSON('/api/edge/candidates'); } catch (err) { notify(err.message, 'error'); return; }
  const last = (EW.cand.state || {}).answers;
  EW.mode = mode;
  EW.step = 0;
  EW.far = 0;
  EW.saved = null;
  EW.pwStored = false;
  EW.last.dlg = null;
  EW.a = last && mode !== 'setup' ? JSON.parse(JSON.stringify(last)) : {
    placement: 'exit', controller: { host: '', domain: '', port: 8470, bind: '', public_ok: false, main_host: '' }, exits: [], sites: [], domains: [], resource: null };
  // the page's address is the host's LAN address (or 127.0.0.1) unless a person types one: never every address by default
  EW.a.controller = { bind: '', public_ok: false, main_host: '', ...(EW.a.controller || {}) };
  const fa = EW.a.controller.first_admin || {};
  EW.a.controller.first_admin = { name: fa.name || '', email: fa.email || '', password: '', password_again: '' };     // a saved one has no password
  const standbyOf = Object.fromEntries((EW.a.exits || []).filter((e) => e.host && e.standby_of).map((e) => [ewNode(e.host), e.standby_of]));
  // a saved address is kept only while the host still has it (a scan since may have changed them): else its first, as before the choice
  const pubOf = (host, list) => ((list || []).find((x) => x.host === host) || {}).public || [];
  EW.a.exits = (EW.a.exits || []).filter((e) => e.host).map((e) => ({ host: e.host, devices_port: e.devices_port || '',
    address: !e.pve && pubOf(e.host, EW.cand.exits).includes(e.address) ? e.address : '',
    via: e.pve ? { pve: e.pve, iface: e.iface, public: pubOf(e.pve, EW.cand.proxmox).includes(e.public) ? e.public : '', guest: e.guest } : null }));
  if (EW.a.resource) EW.a.resource = { ...EW.a.resource, roles: ewRoles(EW.a.resource, standbyOf) };
  EW.a.sites = (EW.a.sites || []).map((s) => ({ host: s.host, allow: (s.allow || []).join(', ') }));
  EW.a.domains = (EW.a.domains || []).map((d) => ({ name: d.name, kind: d.kind, hosting: d.hosting === 'internal' ? 'manual' : d.hosting,
    exits: d.exits || [], wildcard: !!d.wildcard }));
  if (EW.dlg) EW.dlg.remove();
  EW.dlg = el('dialog', { class: 'swdlg ewdlg', 'aria-label': 'Set up the edge' });
  EW.dlg.addEventListener('cancel', (ev) => { ev.preventDefault(); EW.dlg.close(); });
  // a refusal shown at the bottom goes once the person changes something: Next checks again
  EW.dlg.addEventListener('input', () => { const m = $('#ewmsg'); if (m && m.classList.contains('st-failed')) { m.textContent = ''; m.className = 'small grow'; } });
  const dlg = EW.dlg;
  dlg.addEventListener('close', () => {             // a password not sent yet does not outlive the dialog: not in the state, nor its boxes
    const f = EW.a && EW.a.controller.first_admin;
    if (f) { f.password = ''; f.password_again = ''; }
    for (const i of dlg.querySelectorAll('input[type=password]')) i.value = '';
    clearTimeout(EW.follow.dlg);
    if (content && content.isConnected) edgeView(content).catch(() => {});
  });
  document.body.append(EW.dlg);
  EW.dlg.showModal();
  ewRender();
}

// to step i: back at once; forward only through the checks of each step on the way, stopping at the first that fails
async function ewGo(i) {
  if (EW.busy) return;
  EW.busy = true;
  try {
    while (EW.step < i) {
      const why = ewCheck() || (ewKey() === 'place' ? await ewPlaceAsked() : '');
      if (why) { ewRender(); ewSay(why); return; }
      EW.step += 1;
    }
    EW.step = i;
    EW.far = Math.max(EW.far, i);
    ewRender();
  } finally { EW.busy = false; }
}
function ewSay(why) { const m = $('#ewmsg'); if (m) { m.textContent = why; m.className = 'st-failed small grow'; } }

function ewRender() {
  const all = ewSteps();
  const last = all.length - 1;
  const steps = el('ol', { class: 'swsteps', 'aria-label': 'Steps' }, ...all.map(([, t], i) => el('li', {
    class: i === EW.step ? 'cur' : i <= EW.far ? 'done' : '', 'aria-current': i === EW.step ? 'step' : 'false' },
  el('button', { type: 'button', disabled: i > EW.far, onclick: () => ewGo(i) }, text('b', String(i + 1)), t))));
  const body = el('section', { class: 'stack', id: 'ewbody' });
  ({ place: ewPlacement, signin: ewSignin, exits: ewExits, sites: ewSites, domains: ewDomains, resource: ewResource, review: ewReview })[ewKey()](body);
  const side = el('aside', { id: 'ewside', class: 'stack' });
  ewSide(side);
  const next = EW.step < last
    ? el('button', { type: 'button', class: 'btn pri', onclick: () => ewGo(EW.step + 1) }, `Next: ${all[EW.step + 1][1]} →`)
    : EW.saved ? null : button('Save the plan', ewSave, 'btn pri');
  EW.dlg.replaceChildren(
    el('header', { class: 'row swhead' }, el('h2', {}, EW.mode === 'add' ? 'Add hosts to the edge' : EW.mode === 'move' ? 'Move the edge controller' : 'Set up the edge'),
      steps, el('span', { class: 'grow' }), button('Close', () => EW.dlg.close(), 'btn ghost sm')),
    el('div', { class: 'swbody' }, body, side),
    el('footer', { class: 'row swfoot' }, EW.step ? button('← Back', () => ewGo(EW.step - 1), 'btn ghost') : null,
      el('p', { id: 'ewmsg', role: 'status', class: 'small grow' }), next));
}

// what has been chosen so far, each part a link back to its step; on the last step, what saving does (and once saved, what is left)
function ewSide(side) {
  if (ewKey() === 'review') {
    if (EW.saved && EW.saved.stage === 'deploy') {
      side.append(el('h3', {}, 'What is left'),
        text('p', 'Finish setup lists it, in order. It follows the plans and the edge controller by itself while it is on screen, and the Edge tab '
          + 'shows the same list until everything on it is done.', 'small'),
        text('p', 'Plans are applied in Changes only: Open in Changes takes you to each.', 'muted small'));
      return;
    }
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
  for (const [label, value, key] of ewRows()) {
    const step = ewIdx(key);
    dl.append(el('dt', {}, el('button', { type: 'button', class: 'linkish', disabled: step > EW.far, onclick: () => ewGo(step) }, label)),
      el('dd', { class: value ? '' : 'muted' }, value || 'none yet'));
  }
  side.append(dl);
}

function ewExitAddress(e) {
  if (e.via && e.via.new) return '';                // a new guest is reached at an address picked once it is scanned
  if (e.via) return e.via.public || ((EW.cand.proxmox.find((p) => p.host === e.via.pve) || {}).public || [])[0] || '';
  return e.address || ((EW.cand.exits.find((h) => h.host === e.host) || {}).public || [])[0] || '';
}

// the answers as [part, what, step key], for the side panel and the review. The first admin's password is never among them
function ewRows() {
  const a = EW.a;
  const c = a.controller;
  const place = { exit: 'on an exit', site: 'on a site host', beside: 'beside this controller' }[a.placement] || a.placement;
  const ctl = ewAdopted() ? `${EW.cand.state.connection.url} (adopted: left as it is)`
    : c.host ? `${c.host}, https://${c.domain || '…'}:${c.port || 8470} (${a.placement})${c.main_host ? `; this controller on ${c.main_host}` : ''}` : `${place}, no host picked`;
  const fa = c.first_admin || {};
  const r = a.resource;
  const rows = [['Edge controller', ctl, 'place']];
  if (ewAsksAdmin()) {
    rows.push(['Your sign-in', fa.name ? `${fa.name}${fa.email ? ` (${fa.email})` : ''}, ${fa.password ? 'password typed' : EW.pwStored ? 'password in the vault' : 'no password yet'}` : '', 'signin']);
  }
  return [...rows,
    ['Exits', a.exits.map((e) => (e.host ? `${e.host}${e.via ? ` behind ${e.via.pve}` : ''}${ewExitAddress(e) ? ` at ${ewExitAddress(e)}` : ''}`
      : `a new guest ${e.via.new.hostname} on ${e.via.pve}`)).join('; '), 'exits'],
    ['Sites', a.sites.map((s) => `${s.host}: allows ${s.allow || 'nothing yet'}`).join('; '), 'sites'],
    ['Domains', a.domains.map((d) => `${d.name || '(no name)'} (${d.kind})${d.kind === 'internal' ? '' : d.hosting === 'exits'
      ? `: nameservers ${ewNameservers(d).map(([n, x]) => `${n} (${x})`).join(', ') || 'none picked'}` : ': its DNS kept by hand'}`).join('; '), 'domains'],
    ['First resource', r ? `${r.name || '(no name)'} at ${r.domain || '(no domain)'}, rule: ${r.rule}; exits: ${ewResourceAnswer(a).exits.map((x) => `${x.exit} (${x.role})`).join(', ') || 'none'}` : '', 'resource']];
}

const EW_ADMIN_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const EW_EMAIL = /^[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
function ewPasswordWhy(fa) {
  const pw = fa.password || '';
  if (!pw && EW.pwStored) return '';
  if (pw.length < 12) return pw ? `The password needs 12 characters or more: it has ${pw.length}.` : 'Type a password for the first admin, 12 characters or more.';
  if (pw.length > 1024) return 'The password is 1024 characters at most.';
  if (pw !== (fa.password_again || '')) return 'The two passwords are not the same.';
  return '';
}

function ewCheck() {
  const a = EW.a;
  const key = ewKey();
  if (key === 'place' && !ewAdopted()) {
    if (!a.controller.host) return 'Pick the host the edge controller runs on.';
    if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(a.controller.domain || '')) return 'The edge controller needs a domain name, such as edge.example.net.';
    const w = ewWay();
    if (w && w.error) return ewCap(w.error);
  }
  if (key === 'signin') {
    const fa = a.controller.first_admin;
    if (!fa.name) return 'Give the first admin a name, such as alice.';
    if (!EW_ADMIN_NAME.test(fa.name)) return 'The name is lower-case letters, digits, dots, dashes and underscores, and starts with a letter or a digit.';
    if (fa.email && !EW_EMAIL.test(fa.email)) return 'The email is an address such as alice@example.org.';
    const why = ewPasswordWhy(fa);
    if (why) return why;
  }
  if (key === 'exits') {
    const connected = (EW.cand.state || {}).connected;
    if (!a.exits.length && !connected) return 'Pick at least one exit.';
    const w = ewWay();
    const host = a.controller.host;
    if (w && w.path === 'edge' && !connected && !a.exits.some((e) => e.host === host)) {
      return `This controller reaches the edge controller through the exit on ${host}: pick ${host} as an exit too, or go back to Placement and publish the page on an address this controller reaches.`;
    }
    const seen = {};
    for (const e of a.exits) {
      const ip = ewExitAddress(e);
      const name = e.host || (e.via.new && e.via.new.hostname);
      if (ip && seen[ip]) return `${seen[ip]} and ${name} would both use ${ip}: pick another public address for one of them.`;
      if (ip) seen[ip] = name;
    }
  }
  if (key === 'domains') {
    for (const d of a.domains) {
      if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/i.test(d.name || '')) return 'Each domain needs its name, such as example.org.';
      if (d.kind === 'external' && d.hosting === 'exits' && !d.exits.length) return `Pick the exits that are ${d.name}'s nameservers.`;
    }
  }
  return '';
}

// How this controller reaches the edge controller's page, as Save the plan works it out (candidates' way_in, from the same rule): for
// the page on its default address only. null when that depends on an address typed or the internet box (Next asks the server then), or
// on how it was set up before (Add hosts, Move).
function ewCtlCand() { return (EW.cand.controller || []).find((x) => x.host === EW.a.controller.host); }
function ewWay() {
  const c = EW.a.controller;
  const h = ewCtlCand();
  if (!h || !h.way_in || ewAdopted() || (c.admin && c.admin !== 'auto') || String(c.bind || '').trim() || c.public_ok) return null;
  return h.way_in[c.main_host || ''] || null;
}

// with an address typed (or the page on the internet), the server answers whether this controller reaches it there: the same check as
// Save the plan, on these answers alone. What only later steps settle (the exits) is left for them.
async function ewPlaceAsked() {
  const c = EW.a.controller;
  if (ewAdopted() || ewWay() || (c.admin && c.admin !== 'auto') || !(String(c.bind || '').trim() || c.public_ok)) return '';
  const h = (EW.cand.exits || []).find((x) => x.host === c.host);
  const { first_admin: _fa, ...ctl } = c;
  try {
    const got = await (await postJSON('/api/edge/check', { answers: { placement: EW.a.placement, controller: { ...ctl, port: Number(c.port) || 8470 },
      exits: h && h.ok ? [{ host: c.host }] : [], sites: [], domains: [], resource: null } })).json();
    if (got.ok || /pick at least one exit|cannot be an exit|no exit runs there/.test(got.error || '')) return '';
    return ewCap(got.error);
  } catch { return ''; }                   // Save the plan checks it again in any case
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
  const h = ewCtlCand();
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

// under "This controller runs on": what the save will make of the host picked, said before Next
function ewWayNote() {
  const c = EW.a.controller;
  const w = ewWay();
  if (!w) return null;
  const h = ewCtlCand();
  if (w.error && !c.main_host && h && h.local_exit !== false) {
    return ewHint(`${c.host} has no LAN address this controller can reach, so this controller reaches the page over the edge network, through the exit on ${c.host}. `
      + 'Say which host this controller runs on: its end of that tunnel is set up there.', 'st-warn small');
  }
  if (w.error) return ewHint(ewCap(w.error), 'st-failed small');
  if (w.path === 'edge') {
    return ewHint(`${c.main_host} reaches the page over the edge network: it becomes a device of the exit on ${c.host}, set up by a plan of its own. `
      + `Pick ${c.host} as an exit on the Exits step.`, 'st-ok small');
  }
  return ewHint(c.main_host ? `${c.main_host} reaches the page directly, at ${ewDefaultBind()}.` : `This controller is taken to reach the page directly, at ${ewDefaultBind()}.`, 'st-ok small');
}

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
  const cand = ewCtlCand();
  const way = ewWay();
  const needed = !!(way && cand && cand.needs_main_host);
  const main = ewSelect(a.controller, 'main_host', [['', needed ? 'Pick the host it runs on' : 'Not one of these hosts, or on the same LAN'],
    ...EW.cand.controller.map((h) => [h.host, h.host])], 'The host this controller runs on');
  main.addEventListener('change', () => ewRender());          // what the save makes of it is said under it at once
  // typing an address or ticking the box changes what can be said before Next: the note under the host is redone in place (a redraw on
  // blur would swallow the click on Next)
  const wayBox = el('div', { class: 'ewway' }, ewWayNote());
  const redo = () => wayBox.replaceChildren(...[ewWayNote()].filter(Boolean));
  const bind = ewInput(a.controller, 'bind', { placeholder: ewDefaultBind() });
  bind.addEventListener('input', redo);
  const pub = ewCheckbox(a.controller, 'public_ok', 'I want my management page on the internet');
  pub.querySelector('input').addEventListener('change', redo);
  body.append(el('h3', {}, 'Where should the edge controller run?'), choices,
    el('div', { class: 'ewform' },
      field('Its host', host, 'grow'),
      field('Its name, for browsers and nodes', ewInput(a.controller, 'domain', { placeholder: 'edge.example.net' }), 'grow'),
      field('Port', ewInput(a.controller, 'port', { type: 'number', min: 1024, max: 65535 }), 'port')),
    el('h3', {}, 'Its management page'),
    el('div', { class: 'ewform' },
      field('Published on (address)', bind, 'grow'),
      field(needed ? 'This controller runs on (needed)' : 'This controller runs on', main, `grow${needed && !a.controller.main_host ? ' ewneed' : ''}`)),
    wayBox,
    ewHint(`Empty: ${ewDefaultBind()}, the host's LAN address, or 127.0.0.1 when it has none. From elsewhere, reach it from a device of an exit (edge-admin.edge.internal) once you turn that on on its page.`),
    pub,
    ewHint('Only for a page on a public address. It stays behind the sign-in service with a second factor, and a warning stays here and on the edge controller for as long as it is.'),
    ewHint('Always: the page is behind its own sign-in with a second factor, its nodes\' API takes only signed requests, and this controller signs its own requests with its key and backs it up every night.', 'small ewnote'));
}

function ewSignin(body) {
  const fa = EW.a.controller.first_admin;
  const say = el('p', { id: 'ewpwsay', class: 'ewhint small', 'aria-live': 'polite' });
  const tell = () => {
    const pw = fa.password || '';
    if (!pw && !fa.password_again) {
      say.textContent = EW.pwStored ? 'The password typed before is in the vault: type one only to change it.' : '12 characters or more, on one line.';
      say.className = 'ewhint small muted';
      return;
    }
    const why = ewPasswordWhy(fa);
    say.textContent = why || 'Good: 12 characters or more, and the two are the same.';
    say.className = `ewhint small ${why ? (pw.length >= 12 && fa.password_again ? 'st-failed' : 'muted') : 'st-ok'}`;
  };
  // set as a property, never as an attribute, so the password is not in the page's markup
  const secret = (key, label) => {
    const i = el('input', { type: 'password', autocomplete: 'new-password', 'aria-label': label, maxlength: 1024 });
    i.value = fa[key] || '';
    i.addEventListener('input', () => { fa[key] = i.value.replace(/[\r\n]/g, ''); tell(); });
    return i;
  };
  const name = ewInput(fa, 'name', { placeholder: 'alice', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', 'aria-label': 'The first admin\'s name' });
  name.addEventListener('input', () => { if (name.value !== name.value.toLowerCase()) { name.value = name.value.toLowerCase(); fa.name = name.value; } });
  tell();
  body.append(el('h3', {}, 'Your sign-in on the edge controller'),
    ewHint('The edge controller\'s page has a sign-in of its own, with a second factor, separate from this controller\'s. This makes its first admin: you. '
      + 'More people are added later on its page.'),
    el('div', { class: 'ewform' },
      field('Name', name, 'grow'),
      field('Email (optional)', ewInput(fa, 'email', { type: 'email', placeholder: 'alice@example.org', autocomplete: 'email', 'aria-label': 'The first admin\'s email' }), 'grow')),
    el('div', { class: 'ewform' }, field('Password', secret('password', 'The first admin\'s password'), 'grow'),
      field('Password again', secret('password_again', 'The first admin\'s password again'), 'grow')),
    say,
    ewHint('The password goes into the vault when you save, released only to the step that makes this user on the edge controller\'s host, and '
      + 'taken out of the vault once the user exists. It is never in a plan, a log or the audit log, and is not shown again. '
      + 'A user of this name that is there already is left as it is.', 'small ewnote'),
    el('h3', {}, 'The second factor'),
    ewHint(`Once the plans have run, open the edge controller's page, sign in as ${fa.name || 'this user'} and register a second factor, such as an `
      + 'authenticator app. To make sure it is you, the page asks for a one-time code that the edge controller writes on its own host, not in a mail. '
      + 'Finish setup, after Save the plan, gives the command that reads it there.'));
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

// an exit's public address: one chip per IPv4 address of its host when it has several (the first unless another is picked)
function ewAddressPick(h, chosen) {
  const cur = chosen.address && h.public.includes(chosen.address) ? chosen.address : h.public[0];
  const group = el('div', { class: 'ewaddrs', role: 'radiogroup', 'aria-label': `Public address of exit ${h.host}` }, ...h.public.map((ip) => {
    const r = el('input', { type: 'radio', name: `ewaddr-${h.host}`, value: ip });
    r.checked = ip === cur;
    r.addEventListener('change', () => { chosen.address = ip; ewRender(); });
    return el('label', { class: `check ewchip${ip === cur ? ' on' : ''}` }, r, el('span', { class: 'mono' }, ip));
  }));
  return el('div', { class: 'stack ewpick' }, text('span', 'Reached at', 'small muted'), group);
}

// every public address of every host, and what it is for: as picked in this wizard now, else as the server says (the plan saved last, or
// why the host cannot be an exit)
function ewAddressRows() {
  const now = new Map();
  for (const e of EW.a.exits) {
    const ip = ewExitAddress(e);
    if (!ip) continue;
    if (e.via) now.set(`${e.via.pve} ${ip}`, e.host ? `exit ${ewNode(e.host)}, in a guest (${e.host}) behind this Proxmox VE host` : `the new guest ${e.via.new.hostname}`);
    else now.set(`${e.host} ${ip}`, `exit ${ewNode(e.host)}`);
  }
  return (EW.cand.addresses || []).map((x) => {
    const by = now.get(`${x.host} ${x.address}`);
    if (by) return [x, 'used', `Used by ${by}`];
    if (x.state === 'used') return [x, 'free', `Free in these answers (the plan saved last used it for exit ${x.exit})`];
    return [x, x.state, ewCap(x.text)];
  });
}
function ewAddressPanel() {
  const rows = ewAddressRows();
  if (!rows.length) return null;
  const cls = { used: 'ewst done', free: 'ewst waiting', unusable: 'ewst failed', ipv6: 'ewst unknown' };
  const word = { used: 'used', free: 'free', unusable: 'cannot be used', ipv6: 'IPv6' };
  return el('details', { class: 'ewmore', open: true }, el('summary', {}, `Every public address found (${rows.length})`),
    el('div', { class: 'ewaddrtable' }, ewTable(['Address', 'Host', 'State', 'What it is for'], rows.map(([x, st, says]) => [
      el('span', { class: 'mono' }, x.address), x.host, text('span', word[st] || st, cls[st] || 'ewst unknown'), text('span', says, 'small')]))));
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
      if (on) a.exits.push({ host: h.host, devices_port: '', address: '', via: null }); else a.exits = a.exits.filter((e) => e.host !== h.host);
      ewRender();
    });
    if (chosen && !chosen.via) {
      const sub = el('div', { class: 'ewsub' });
      if ((h.public || []).length > 1) sub.append(ewAddressPick(h, chosen));
      sub.append(field('Remote devices\' port (udp, optional)', ewInput(chosen, 'devices_port', { type: 'number', placeholder: '51821' }), 'ewport'));
      if ((h.public6 || []).length) sub.append(ewHint(`IPv6 ${h.public6.join(', ')}: listed only, as an exit is reached at an IPv4 address.`, 'muted small ewv6'));
      row.append(sub);
    }
    list.append(row);
  }
  if (!ordered.length) list.append(ewHint('No host has been scanned yet. Scan a host with a public address first.'));
  body.append(list);
  if (EW.cand.proxmox.length) {
    const vias = a.exits.filter((e) => e.via);
    const box = el('details', { class: 'ewmore', open: vias.length > 0 }, el('summary', {}, 'Or: an exit in a guest behind a Proxmox VE host\'s public address'));
    for (const p of EW.cand.proxmox) {
      const guestHosts = EW.cand.exits.filter((h) => h.host !== p.host && h.scanned).map((h) => [h.host, h.host]);
      const taken = Object.fromEntries(vias.filter((e) => e.via.pve === p.host).map((e) => [ewExitAddress(e), e.host || e.via.new.hostname]));
      const free = p.public.find((ip) => !taken[ip]) || p.public[0] || '';
      const pick = { guest_host: '', iface: 'vmbr0', public: free, new_name: '', kind: 'vm', storage: 'local-lvm', ip: '', gateway: '' };
      const add = button('Use this guest', () => {
        if (!pick.guest_host) return;
        a.exits = a.exits.filter((e) => e.host !== pick.guest_host);
        a.exits.push({ host: pick.guest_host, devices_port: '', address: '', via: { pve: p.host, iface: pick.iface, public: pick.public, guest: '' } });
        ewRender();
      }, 'btn sm');
      const make = button('Make a new Debian 13 guest', () => {
        if (!pick.new_name) return;
        a.exits.push({ host: '', via: { pve: p.host, new: { kind: pick.kind, hostname: pick.new_name, storage: pick.storage, ip: pick.ip || 'dhcp', gateway: pick.gateway } } });
        ewRender();
      }, 'btn sm');
      const addrs = p.public.map((ip) => [ip, taken[ip] ? `${ip} (used by ${taken[ip]})` : ip]);
      box.append(el('div', { class: 'card stack' }, el('b', {}, `${p.host} (${p.public.join(', ')})`),
        ewHint(`Forwards tcp 80 and 443 and udp ${EW.cand.wg_port} to the guest (and its remote devices' port, when it has one), never 22 or 8006 and never the edge controller's page, with a rollback timer.`),
        el('div', { class: 'ewform' }, field('A scanned guest', ewSelect(pick, 'guest_host', [['', 'Pick one'], ...guestHosts], 'Guest'), 'grow'),
          field('Public interface', ewInput(pick, 'iface'), 'grow'),
          field('Public address', ewSelect(pick, 'public', addrs, `Public address of ${p.host}`), 'grow'), el('div', { class: 'ewbtn' }, add)),
        el('div', { class: 'ewform' }, field('Or a new one, named', ewInput(pick, 'new_name', { placeholder: 'exit1' }), 'grow'),
          field('As', ewSelect(pick, 'kind', [['vm', 'a VM'], ['lxc', 'an LXC container']], 'Kind'), 'grow'), field('Storage', ewInput(pick, 'storage'), 'grow'),
          field('Address/prefix', ewInput(pick, 'ip', { placeholder: '10.10.10.20/24' }), 'grow'), field('Gateway', ewInput(pick, 'gateway', { placeholder: '10.10.10.1' }), 'grow'),
          el('div', { class: 'ewbtn' }, make))));
    }
    if (vias.length) box.append(ewTable(['Exit', 'Behind', 'At', ''], vias.map((e) => [e.host || `new: ${e.via.new.hostname}`, e.via.pve,
      el('span', { class: 'mono' }, ewExitAddress(e)), button('Remove', () => { a.exits = a.exits.filter((x) => x !== e); ewRender(); }, 'btn sm')])));
    body.append(box);
  }
  const panel = ewAddressPanel();
  if (panel) body.append(panel);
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
    if (chosen) row.append(el('div', { class: 'ewsub' }, field('Allows', ewInput(chosen, 'allow', { placeholder: `${h.private[0] || '192.168.1.10'}:443` }), 'ewwide')));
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
          const e = EW.a.exits.find((y) => y.host && ewNode(y.host) === x);
          const ip = e ? ewExitAddress(e) : '';
          return el('label', { class: `check ewchip${d.exits.includes(x) ? ' on' : ''}` }, cb, el('span', {}, x),
            d.exits.includes(x) ? text('span', ` as ${ewNameservers(d).filter(([, y]) => y === x).map(([n]) => n).join(' and ')}${ip ? ` = ${ip}` : ''}`, 'muted') : '');
        });
        row.append(el('div', { class: 'stack' }, text('span', 'Its nameservers', 'small muted'),
          names.length ? el('div', { class: 'row wrap' }, ...boxes) : ewHint('Pick an exit first.')));
        if (d.exits.length === 1) row.append(text('p', 'One exit is both ns1 and ns2 (registries ask for two names): one server, no redundancy. A second exit takes ns2.', 'st-warn small'));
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
  const { first_admin: fa, ...ctl } = a.controller;
  let first = null;
  if (fa && fa.name) {
    first = { name: fa.name, email: fa.email || '' };
    if (ewAsksAdmin() && fa.password) Object.assign(first, { password: fa.password, password_again: fa.password_again });
  }
  return {
    placement: a.placement, controller: { ...ctl, port: Number(a.controller.port) || 8470, first_admin: first || undefined },
    exits: a.exits.map((e) => ({ host: e.host || undefined, devices_port: e.devices_port || undefined, address: (!e.via && e.address) || undefined, via: e.via || undefined })),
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
  const dl = el('dl', { class: 'ewfacts ewreview' });
  for (const [label, value, key] of ewRows()) {
    dl.append(el('dt', {}, label), el('dd', { class: value ? '' : 'muted' }, value || 'none',
      ' ', el('button', { type: 'button', class: 'linkish small', onclick: () => ewGo(ewIdx(key)) }, 'Change')));
  }
  const out = el('div', { id: 'ewsaved', class: 'stack' });
  const r = EW.saved;
  if (!r) {
    body.append(el('h3', {}, 'Check and save'), dl, out);
    return;
  }
  if (r.stage !== 'deploy') {               // a new guest's plan: no Finish setup list for it
    out.append(ewSaved(r));
    body.append(el('h3', {}, 'Saved'), out, dl);
    return;
  }
  // saved: what was saved in a line, then what is left, in order (the plans first, each with its state and Open in Changes)
  out.append(el('div', { class: 'card stack ewsavedline', role: 'status' }, text('p', ewSavedText(r), 'st-ok'),
    (r.notes || []).length ? el('details', { class: 'ewmore' }, el('summary', {}, `What the plans do (${r.notes.length} notes)`),
      ...r.notes.map((n) => text('p', n, 'muted small ewhint'))) : null),
  ewFinish('dlg', EW.last.dlg, r));
  body.append(out, el('details', { class: 'ewmore' }, el('summary', {}, 'The answers saved'), dl));
}

async function ewSave() {
  const out = $('#ewsaved');
  try {
    EW.saved = await (await postJSON('/api/edge/plan', { answers: ewAnswers() })).json();
    const fa = EW.a.controller.first_admin;
    // in the vault only when the server says so (a new guest's plan alone stores none): either way it is not kept here
    if (EW.saved.password_stored) EW.pwStored = true;
    if (fa) { fa.password = ''; fa.password_again = ''; }
    EW.last.dlg = null;
    ewRender();
  } catch (err) { if (out) out.replaceChildren(text('p', err.message, 'st-failed')); }
}
