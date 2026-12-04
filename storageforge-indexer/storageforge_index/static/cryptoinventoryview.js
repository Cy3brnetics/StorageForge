'use strict';
/* The crypto inventory (GET /api/crypto/inventory, cryptoinventory.py) under Admin → Controller maintenance, below the SSH key exchange
   policy: the counts of each status, then a table per section, with the fix under every row that needs action. Loaded by /admin only,
   after ui.js, so it builds with el() and text(): text goes in as text, never as HTML. */

const CI_STATUS = {
  pq: ['post-quantum', 'st-ok'],
  hybrid: ['hybrid', 'st-ok'],
  'classical-exception': ['classical, with an exception', 'st-warn'],
  'classical-no-pq': ['classical, no post-quantum option', 'muted'],
  'needs-action': ['needs action', 'st-failed'],
};
const CI_ORDER = ['pq', 'hybrid', 'classical-exception', 'classical-no-pq', 'needs-action'];
const ciLabel = (s) => (CI_STATUS[s] || [s])[0];
const ciClass = (s) => (CI_STATUS[s] || [null, 'muted'])[1];

/* "3 post-quantum · 10 hybrid · 0 classical, with an exception · …": the summary keys use underscores. */
function ciSummaryText(summary) {
  return CI_ORDER.map((s) => `${(summary || {})[s.replace(/-/g, '_')] || 0} ${ciLabel(s)}`).join(' · ');
}

/* Acknowledge on a row of what is installed on a host (r.ack: {host, destination} or {host, legacy: true}): the admin checked the host,
   and the server drops only what is stale there now. It takes settings.manage, a fresh password (api() asks for it) and, for someone with a
   hardware key, a touch on it (pqStepped, from pqsshview.js, which the Admin page loads too). */
function ciAck(r) {
  const msg = text('span', '', 'small');
  const send = async () => {
    const opts = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(r.ack) };
    try {
      const got = typeof pqStepped === 'function' ? await pqStepped('/api/crypto/ssh/acknowledge', opts) : await (await api('/api/crypto/ssh/acknowledge', opts)).json();
      msg.textContent = `Acknowledged: ${(got.acknowledged || []).length} record(s) dropped. Reload to see the inventory now.`;
      msg.className = 'st-ok small';
    } catch (err) { msg.textContent = err.message; msg.className = 'st-failed small'; }
  };
  return el('p', { class: 'row wrap small' }, el('button', { type: 'button', class: 'btn sm', 'data-ack': r.id, onclick: send }, 'Acknowledge'), msg);
}

function ciRow(r) {
  const what = el('td', { 'data-subject': r.host || r.device || r.peer || null }, text('span', r.item || ''));
  const detail = el('td', {}, text('span', r.detail || '', 'small'));
  if (r.action) detail.append(el('p', { class: 'small' }, text('b', 'To do: '), text('span', r.action)));
  if (r.ack && can('settings.manage')) detail.append(ciAck(r));
  return el('tr', { 'data-row': r.id, 'data-status': r.status },
    el('td', {}, text('span', ciLabel(r.status), `${ciClass(r.status)} small`)),
    what, el('td', {}, text('code', r.mechanism || '')), detail);
}

function ciSection(sec) {
  const rows = sec.rows || [];
  return el('div', { class: 'stack', 'data-section': sec.key },
    text('h4', sec.title || sec.key),
    rows.length ? el('table', { class: 'tbl small' },
      el('thead', {}, el('tr', {}, ...['Status', 'What', 'Mechanism', 'Detail'].map((h) => text('th', h)))),
      el('tbody', {}, ...rows.map(ciRow))) : text('p', 'Nothing here.', 'muted small'));
}

/* Admin → Controller maintenance. Returns a card, or null without security.view. */
async function cryptoInventoryCard() {
  if (!can('security.view')) return null;
  let inv;
  try { inv = await (await api('/api/crypto/inventory')).json(); } catch (err) {
    return el('div', { class: 'card stack', id: 'crypto-inventory-card' }, text('h3', 'Crypto inventory'), text('p', err.message, 'st-failed'));
  }
  const need = (inv.summary || {}).needs_action || 0;
  return el('div', { class: 'card stack', id: 'crypto-inventory-card' },
    text('h3', 'Crypto inventory'),
    text('p', 'Every place StorageForge uses public-key crypto. By the owner\'s directive it is post-quantum everywhere, and classical only under '
      + 'an exception someone recorded or where no post-quantum option exists yet, with the reason. Read from what is recorded: nothing is probed.', 'muted small'),
    text('p', ciSummaryText(inv.summary), need ? 'st-failed small' : 'small'),
    ...(inv.sections || []).map(ciSection));
}
