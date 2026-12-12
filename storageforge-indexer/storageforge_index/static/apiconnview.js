'use strict';
/* Keys → Platform connections (apiconn.py): StorageForge reading a Proxmox VE, Backup Server or Datacenter Manager through its own API.
   The order is the guide first (the least the token needs, and the commands that make it), then the token, then the certificate: the
   token is sent nowhere until a person has accepted the certificate the platform presents. The token's secret is typed once and goes to
   the vault; no answer brings it back, so this page never holds it after the form is sent. */

const vapiMsg = (msg, ok) => { const m = $('#platformmsg'); m.hidden = false; m.className = ok ? 'st-ok' : 'st-failed'; m.replaceChildren(msg); };
const vapiDo = async (fn) => { try { await fn(); } catch (err) { vapiMsg(err.message, false); } };
let VAPI_KINDS = {};                 // kind -> what the connect screen says beside each field, from GET /api/keys/platforms
const VAPI_STATE = { 'certificate-unaccepted': 'certificate not accepted yet: nothing has been sent', 'certificate-changed': 'the certificate changed: nothing is sent until you accept it',
  'not-read': 'not read yet', ok: 'read', failed: 'the last read failed' };
const VAPI_ACTION_STEP = {
  'pve:power': 'api-pve-power', 'pve:snapshot': 'api-pve-snapshot', 'pve:rollback': 'api-pve-rollback', 'pve:backup': 'api-pve-backup',
  'pbs:restore-test': 'api-pbs-restore-test', 'pbs:backup': 'api-pbs-backup',
  'truenas:snapshot': 'api-truenas-snapshot',
  'xo:create-vm': 'xo-vm', 'xo:snapshot': 'api-xo-snapshot', 'xo:power': 'api-xo-power',
  'dockhand:redeploy': 'api-stack-redeploy', 'portainer:redeploy': 'api-stack-redeploy', 'komodo:redeploy': 'api-stack-redeploy',
};

/* The Stage links of a connection: one per action turned on, to the main page's Changes panel with that step's form open
   (changes.js, chStageLink). This page has no change plan of its own, so the link carries the step's type and the connection and the
   main page checks both before it opens anything. None while the certificate is not accepted, or for an account that cannot edit plans. */
function vapiStageLinks(c, canPlan) {
  if (!canPlan || c.state === 'certificate-unaccepted' || c.state === 'certificate-changed') return [];
  return (c.actions || []).map((a) => ({ action: a, step: VAPI_ACTION_STEP[`${c.kind}:${a}`] })).filter((x) => x.step)
    .map(({ action, step }) => ({ label: `Stage ${action}…`, href: `/${sfFormatHash(['topo', 'changes'], { stage: step, target: `api:${c.name}` })}` }));
}

function vapiGuide(g) {
  const steps = sfNode('ol', { class: 'stack' }, g.steps.map((s) => sfNode('li', {}, sfNode('p', {}, s.say), sfNode('p', { class: 'muted' }, `Where: ${s.where}`),
    s.run.length ? sfNode('pre', {}, sfNode('code', {}, s.run.join('\n'))) : null)));
  return sfNode('div', { class: 'stack', id: 'platformguide' },
    sfNode('p', {}, sfNode('b', {}, 'The least it needs: '), g.least, '.'),
    sfNode('p', { class: 'muted' }, g.why_role, ' ', g.scope),
    g.reach ? sfNode('p', { class: 'st-warn' }, g.reach) : null,
    steps,
    g.actions.length ? sfNode('p', { class: 'muted' }, 'Read-only by default. Actions, each asked for only when you turn it on: ',
      g.actions.map((a) => `${a.action} (${a.privs.join(', ')} on ${a.on})`).join('; '), '.') : sfNode('p', { class: 'muted' }, g.no_actions || 'Read-only.'),
    sfNode('p', { class: 'muted' }, 'Never: ', g.never.join('; '), '.'),
    sfNode('p', { class: 'muted' }, `Written from the platform's documentation as published on ${g.fetched}. This platform is ${g.label}.`));
}

async function vapiAccept(c, offered) {
  const cert = offered || (await getJSON(`/api/keys/platforms/${c.conn_id}/certificate`)).certificate;
  const file = { pve: '/etc/pve/local/pve-ssl.pem', pbs: '/etc/proxmox-backup/proxy.pem', pdm: '/etc/proxmox-datacenter-manager/auth/api.pem' }[c.kind];
  const where = file ? `on the platform, run\n\nopenssl x509 -noout -fingerprint -sha256 -in ${file}` : `it is ${(VAPI_KINDS[c.kind] || {}).cert_file || 'the certificate the platform serves'}`;
  const ok = await confirmDialog({ title: `Accept the certificate of ${c.name}?`, confirm: 'Accept it',
    body: `${c.base_url} presents the certificate below. Compare its fingerprint with the platform's own before you accept it: ${where}.\n\nThe token is sent only to a server that presents this certificate.`,
    items: [`SHA-256 ${cert.sha256}`, ...(cert.subject ? [`subject ${cert.subject}`, `issuer ${cert.issuer}${cert.self_signed ? ' (self-signed)' : ''}`] : []),
      ...(c.cert_sha256 ? [`accepted before: ${c.cert_sha256}`] : [])] });
  if (!ok) return false;                     // cancelled: nothing is sent and nothing on the page changes
  await postJSON(`/api/keys/platforms/${c.conn_id}/certificate`, { sha256: cert.sha256 });
  return true;
}

function vapiReadback(rb) {
  if (!rb) return null;
  const parts = [sfNode('span', { class: rb.verdict === 'exact' ? 'st-ok' : rb.verdict === 'over' ? 'st-failed' : 'st-warn' },
    { exact: 'The token can do exactly what the guide asks.', short: 'The token lacks something a feature needs.', over: 'The token can do more than the controller needs.' }[rb.verdict])];
  for (const s of rb.short || []) parts.push(sfNode('span', { class: 'm' }, ` ${s.what}: add ${s.add}.`));
  if ((rb.over || []).length) parts.push(sfNode('span', { class: 'm' }, ` More than needed: ${rb.over.map((o) => `${o.priv} on ${o.path}`).join(', ')}.`));
  for (const n of rb.notes || []) parts.push(sfNode('span', { class: 'm' }, ` ${n}.`));
  return sfNode('div', { class: 'readback' }, parts);
}

/* A new token without a gap: the server tries it against the platform (the read-back) and takes it only when the platform does, it reads
   what the old one read and can do no more than needed. Otherwise the old token stays and the reason is shown. */
async function vapiReplace(c) {
  const tokenId = sfNode('input', { id: 'platnewid', required: true, autocomplete: 'off', spellcheck: false, value: c.token_id });
  const secret = sfNode('input', { id: 'platnewtoken', required: true, type: 'password', autocomplete: 'off', spellcheck: false });
  const expires = sfNode('input', { id: 'platnewexpiry', type: 'date' });
  const form = sfNode('form', { class: 'stack', id: 'platreplace' },
    sfNode('p', { class: 'muted' }, `Make the new token on ${c.title} as the guide shows, with an expiry date. It is checked against the platform before the old one is dropped; if it is refused, the old one stays.`),
    sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'New token ID'), tokenId),
    sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'New token secret'), secret),
    sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Expires on'), expires, sfNode('small', {}, 'Only needed where the platform cannot say; a date it reads back wins.')),
    sfNode('div', { class: 'row end' }, sfNode('button', { class: 'btn pri', type: 'submit' }, 'Check it, then replace')));
  form.addEventListener('submit', (ev) => { ev.preventDefault(); vapiDo(async () => {
    const body = { token_id: tokenId.value.trim(), token: secret.value, expires_at: expires.value || null };
    secret.value = '';
    const got = await (await postJSON(`/api/keys/platforms/${c.conn_id}/token`, body)).json();
    body.token = null;
    vapiMsg(`${c.name} now uses ${got.connection.token_id}. ${got.note}`, true);
    loadPlatforms(false);
  }); });
  const li = $(`#platformlist li[data-platform="${c.name}"]`);
  if (li && !li.querySelector('#platreplace')) li.append(form);
}

async function vapiActions(c, avail) {
  const li = $(`#platformlist li[data-platform="${c.name}"]`);
  if (!li) return;
  const prev = li.querySelector('.plat-actions');
  if (prev) { prev.remove(); return; }
  const cur = new Set(c.actions || []);
  const boxes = avail.map((a) => {
    const name = typeof a === 'string' ? a : a.action;
    const label = typeof a === 'string' ? a : `${a.action} — ${a.title || (a.privs || []).join(', ')}`;
    const cb = sfNode('input', { type: 'checkbox', value: name });
    cb.checked = cur.has(name);
    return { name, cb, node: sfNode('label', { class: 'check' }, cb, label) };
  });
  const guideOut = sfNode('div', { class: 'stack' });
  const form = sfNode('form', { class: 'stack plat-actions' },
    sfNode('p', { class: 'muted small' }, `Enable only the actions you want ${c.name} to carry out. Saving shows the exact permissions the token needs on the platform.`),
    ...boxes.map((b) => b.node),
    sfNode('div', { class: 'row end' }, sfNode('button', { class: 'btn pri sm', type: 'submit' }, 'Save actions')),
    guideOut);
  form.addEventListener('submit', (ev) => { ev.preventDefault(); vapiDo(async () => {
    const chosen = boxes.filter((b) => b.cb.checked).map((b) => b.name);
    const got = await (await api(`/api/keys/platforms/${c.conn_id}/actions`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ actions: chosen }),
    })).json();
    vapiMsg(`${c.name}: actions updated (${chosen.length ? chosen.join(', ') : 'read-only'}).`, true);
    const stepsNodes = [];
    for (const [act, steps] of Object.entries(got.needs || {})) {
      stepsNodes.push(sfNode('p', { class: 'small' }, sfNode('b', {}, `${act}:`)));
      for (const s of steps || []) {
        stepsNodes.push(sfNode('p', { class: 'muted small' }, s.say), (s.run || []).length ? sfNode('pre', {}, sfNode('code', {}, s.run.join('\n'))) : null);
      }
    }
    guideOut.replaceChildren(...stepsNodes);
    if (!stepsNodes.length) loadPlatforms(false);
  }); });
  li.append(form);
}

function vapiRow(c, manage) {
  const li = document.createElement('li');
  li.dataset.platform = c.name;
  li.append(text('span', c.name), text('span', ` ${c.title} at ${c.base_url}${c.host ? ` (host ${c.host})` : ''} · token ${c.token_id} · ${VAPI_STATE[c.state] || c.state}`, 'm'),
    ...(c.read_at ? [text('span', ' · read ', 'm'), timeEl(c.read_at)] : []),
    ...(c.read_error ? [text('span', ` · ${c.read_error}`, 'm')] : []),
    ...(c.actions.length ? [text('span', ` · actions on: ${c.actions.join(', ')}`, 'm')] : [text('span', ' · read-only', 'm')]));
  const exp = c.expiry || {};
  if (exp.state === 'never') li.append(text('span', ' · the token never expires: the guide recommends a date', 'm'));
  else if (exp.at) li.append(text('span', ` · token ${exp.state === 'expired' ? 'expired' : 'expires'} `, exp.state === 'ok' ? 'm' : 'm st-warn'), timeEl(exp.at),
    ...(exp.source === 'given' ? [text('span', ' (the date you gave)', 'm')] : []));
  if (c.token_previous) li.append(text('span', ` · the replaced token ${c.token_previous} works on the platform until you delete it there`, 'm st-warn'));
  const rb = vapiReadback(c.readback);
  if (rb) li.append(rb);
  for (const a of vapiStageLinks(c, can('plans.edit'))) li.append(sfNode('a', { class: 'btn ghost sm', href: a.href }, a.label));
  if (!manage) return li;
  if (c.state !== 'certificate-unaccepted' && c.state !== 'certificate-changed') li.append(button('Replace the token', () => vapiDo(() => vapiReplace(c)), 'btn ghost sm'));
  const availActions = (VAPI_KINDS[c.kind] || {}).actions || [];
  if (availActions.length) li.append(button('Actions…', () => vapiDo(() => vapiActions(c, availActions)), 'btn ghost sm'));
  if (c.token_previous) li.append(button('The old token is deleted', () => vapiDo(async () => {
    await postJSON(`/api/keys/platforms/${c.conn_id}/token/previous`, {});
    loadPlatforms(false);
  }), 'btn ghost sm'));
  if (c.state === 'certificate-unaccepted' || c.state === 'certificate-changed') li.append(button('Accept the certificate', () => vapiDo(async () => {
    if (await vapiAccept(c)) { vapiMsg(`The certificate of ${c.name} is accepted.`, true); loadPlatforms(); }
  }), 'btn ghost sm'));
  else li.append(button('Test', () => vapiDo(async () => {
    const got = await (await postJSON(`/api/keys/platforms/${c.conn_id}/read`, {})).json();
    const n = Object.values(got.counts).reduce((a, b) => a + b, 0);
    vapiMsg(`Read ${n} object${n === 1 ? '' : 's'} from ${c.name}.${got.skipped.length ? ` Not read: ${got.skipped.join('; ')}` : ''}`, got.readback.verdict === 'exact');
    loadPlatforms();
  }), 'btn ghost sm'));
  li.append(button('Remove', () => vapiDo(async () => {
    if (!(await confirmDialog({ title: `Remove ${c.name}?`, confirm: 'Remove', danger: true, typed: c.name,
      body: `Its token is deleted from the vault and what it read is forgotten. The token ${c.token_id} still works on the platform until you delete it there.` }))) return;
    const got = await (await api(`/api/keys/platforms/${c.conn_id}`, { method: 'DELETE' })).json();
    vapiMsg(`Removed ${c.name}. ${got.note}`, true);
    loadPlatforms();
  }), 'btn ghost sm danger'));
  return li;
}

function vapiForm(kinds) {
  const field = (label, input, hint) => sfNode('label', { class: 'sf-field' }, sfNode('span', {}, label), input, hint ? sfNode('small', {}, hint) : null);
  const kind = sfNode('select', { id: 'platkind' }, kinds.map((k) => sfNode('option', { value: k.kind }, k.title)));
  const scope = sfNode('input', { id: 'platscope', autocomplete: 'off', placeholder: '/' });
  const hint = sfNode('small', {});
  const setHint = () => { const k = VAPI_KINDS[kind.value] || {}; hint.textContent = k.scope_hint || ''; scope.placeholder = k.scope_placeholder || '';
    url.placeholder = `https://${kind.value}.example:${k.port || 443}`; tokenId.placeholder = k.token_id_placeholder || ''; idHint.textContent = `The token ID is ${k.token_id_hint || ''}.`; };
  const guideBox = sfNode('div', { class: 'stack', id: 'platguidebox' });
  const name = sfNode('input', { id: 'platname', required: true, maxlength: 40, pattern: '[a-z0-9][a-z0-9-]{0,39}', autocomplete: 'off', placeholder: 'pve-lab' });
  const url = sfNode('input', { id: 'platurl', required: true, autocomplete: 'off', placeholder: 'https://pve.example:8006' });
  const tokenId = sfNode('input', { id: 'plattokenid', required: true, autocomplete: 'off', spellcheck: false, placeholder: 'storageforge@pve!storageforge' });
  const secret = sfNode('input', { id: 'plattoken', required: true, type: 'password', autocomplete: 'off', spellcheck: false });
  const host = sfNode('input', { id: 'plathost', autocomplete: 'off', placeholder: 'found by its address when empty' });
  const expires = sfNode('input', { id: 'platexpiry', type: 'date' });
  const idHint = sfNode('small', {});
  kind.addEventListener('change', setHint);
  setHint();
  const tokenForm = sfNode('form', { class: 'stack', id: 'plattokenform', hidden: true },
    field('Name of this connection', name), field('Address', url, 'https only: plain HTTP is refused.'), sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Token ID'), tokenId, idHint),
    field('Token secret', secret, 'Shown by the platform once. It goes into the vault and is never shown again.'), field('Scanned host it runs on', host),
    field('Token expires on', expires, 'Only where the platform cannot say: a date it reads back wins. A warning comes 30 days before.'),
    sfNode('div', { class: 'row end' }, sfNode('button', { class: 'btn pri', type: 'submit' }, 'Add, then check the certificate')));
  const show = sfNode('button', { class: 'btn', type: 'button' }, 'Show what the token needs');
  show.addEventListener('click', () => vapiDo(async () => {
    const q = scope.value.trim() ? `?scope=${encodeURIComponent(scope.value.trim())}` : '';
    const g = await getJSON(`/api/keys/platforms/guide/${kind.value}${q}`);
    guideBox.replaceChildren(vapiGuide(g));
    tokenForm.hidden = false;
  }));
  tokenForm.addEventListener('submit', (ev) => { ev.preventDefault(); vapiDo(async () => {
    const body = { kind: kind.value, name: name.value.trim(), url: url.value.trim(), token_id: tokenId.value.trim(), token: secret.value, host: host.value.trim() || null, expires_at: expires.value || null };
    secret.value = '';
    const got = await (await postJSON('/api/keys/platforms', body)).json();
    body.token = null;
    const c = got.connection;
    vapiMsg(`${c.name} is added and its token is in the vault. Nothing has been sent to it yet.`, true);
    tokenForm.reset(); tokenForm.hidden = true; guideBox.replaceChildren();
    if (got.certificate && await vapiAccept(c, got.certificate)) {
      const read = await (await postJSON(`/api/keys/platforms/${c.conn_id}/read`, {})).json();
      vapiMsg(`${c.name}: certificate accepted and read. ${vapiReadback(read.readback).textContent}`, read.readback.verdict === 'exact');
    } else if (!got.certificate) vapiMsg(`${c.name} is added, but its certificate could not be fetched: ${got.certificate_error}`, false);
    loadPlatforms(false);
  }); });
  return sfNode('details', { id: 'platadd' }, sfNode('summary', {}, 'Add a platform connection'),
    sfNode('div', { class: 'stack' }, field('Platform', kind), sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'What it should see'), scope, hint),
      sfNode('div', { class: 'row end' }, show), guideBox, tokenForm));
}

async function loadPlatforms(withForm = true) {
  const box = $('#platformbox');
  if (!box) return;
  try {
    const d = await getJSON('/api/keys/platforms');
    VAPI_KINDS = Object.fromEntries(d.kinds.map((k) => [k.kind, k]));
    const manage = can('keys.manage');
    const list = document.createElement('ol'); list.className = 'list'; list.id = 'platformlist';
    list.replaceChildren(...d.connections.map((c) => vapiRow(c, manage)));
    if (!d.connections.length) list.replaceChildren(text('li', 'No platform connections yet.', 'muted'));
    const form = !manage ? '' : (!withForm && $('#platadd')) || vapiForm(d.kinds);
    box.replaceChildren(list, form);
  } catch (err) { box.replaceChildren(text('p', err.message, 'muted')); }
}
