'use strict';
/* Post-quantum SSH key exchange (routes_pq.py, pqpolicy.py): the policy and its exceptions under Admin → Controller maintenance, and a key-exchange
   line with Check now and Grant exception on a host's panel and a network device's card. Loaded by /admin, the main page and /manage, each
   with its own el()/text(), so this builds with the kernel's sfNode only: DOM APIs, never innerHTML with data. */

const PQ_STATUS = {
  pq: 'post-quantum',
  exception: 'classical only: exception',
  refused: 'classical only: refused (no exception)',
  classical: 'classical only: allowed by the prefer policy, flagged',
  unknown: 'not checked yet',
};
const pqCan = (perm) => typeof can === 'function' && can(perm);
const pqT = (tag, s, cls) => sfNode(tag, cls ? { class: cls } : {}, String(s ?? ''));
const pqBtn = (label, fn, cls = 'btn sm') => sfOnClick(sfNode('button', { type: 'button', class: cls }, label), fn);
const pqDay = (ts) => (ts ? fmtDate(ts) : '');
const pqJSON = (method, body) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

/* The policy and the exceptions take a fresh password (api() asks for it) and, for someone with a hardware key, a touch on it. */
const pqB64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const pqUnb64u = (t) => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
async function pqTouchKey() {
  const o = await (await api('/api/security/webauthn/assert/begin', pqJSON('POST', {}))).json();
  const got = await navigator.credentials.get({ publicKey: { ...o, challenge: pqUnb64u(o.challenge), allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: pqUnb64u(c.id) })) } });
  await api('/api/security/webauthn/assert/finish', pqJSON('POST', { id: pqB64u(got.rawId), clientDataJSON: pqB64u(got.response.clientDataJSON),
    authenticatorData: pqB64u(got.response.authenticatorData), signature: pqB64u(got.response.signature) }));
}
async function pqStepped(path, opts) {
  try { return await (await api(path, opts)).json(); } catch (err) {
    if (!err.body || !err.body.webauthn) throw err;
    await pqTouchKey();
    return (await api(path, opts)).json();
  }
}

/* An exception whose address other machines without one share does not reach a script that finds the machine by that address alone: such
   a script cannot see the port. One that names the host (a job, move plan, task or share) is decided for that host, and uses it. */
const pqSharedText = (shared) => (shared && shared.length
  ? `Its address is shared with ${shared.join(', ')}, which has no exception: a script that reaches it by that address alone (a restore test's repository, an rclone remote, a --host run, a git sync remote, a change plan's send) stays post-quantum only; a job, move plan, task or share names the host and uses the exception.` : '');

/* What a line says: "Key exchange: post-quantum (mlkem768x25519-sha256)", "classical only: exception granted by … on …: reason", … */
function pqLineText(st) {
  if (!st) return 'Key exchange: not checked yet';
  const ex = st.exception;
  if (st.status === 'pq') return `Key exchange: post-quantum (${st.kex})${st.still_classical && st.policy === 'strict' ? ' · still offers classical too' : ''}`;
  if (st.status === 'exception' && ex) return `Key exchange: classical only (${st.kex}): exception granted by ${ex.granted_by} on ${pqDay(ex.granted_at)}${ex.expires_at ? `, until ${pqDay(ex.expires_at)}` : ''}: ${ex.reason}`
    + (st.shared_with && st.shared_with.length ? ` · ${pqSharedText(st.shared_with)}` : '');
  if (st.status === 'classical') return `Key exchange: classical only (${st.kex}): allowed by the prefer policy, and flagged`;
  if (st.status === 'refused') return 'Key exchange: classical only: refused (no exception)';
  const err = st.offer && st.offer.error;
  return `Key exchange: not checked yet${err ? ` (last try: ${err})` : ''}`;
}
const pqLineClass = (st) => ({ pq: 'st-ok', exception: 'st-warn', classical: 'st-warn', refused: 'st-failed' }[st && st.status] || 'muted');

/* The grant form: a reason (required) and an optional number of days. */
function pqGrantForm(type, name, done) {
  const reason = sfNode('input', { type: 'text', maxLength: 500, placeholder: 'why this machine cannot offer post-quantum key exchange', 'aria-label': 'Reason' });
  const days = sfNode('input', { type: 'number', min: 1, max: 3650, placeholder: 'days (blank: no expiry)', 'aria-label': 'Days until it expires' });
  const msg = pqT('span', '', 'small');
  const box = sfNode('div', { class: 'row wrap pq-grant' }, reason, days, pqBtn('Grant', async () => {
    try {
      const r = reason.value.trim();
      if (r.length < 3) throw new Error('give a reason');
      if (days.validity && days.validity.badInput) throw new Error('days is a whole number');
      // anything but a few digits goes as typed, for the server to refuse: 1e309 as a number would be Infinity, which JSON sends as null
      // (no expiry), and 22 digits or more would go as 1e+21, which the server reads as no whole number
      const d = days.value.trim();
      await pqStepped('/api/crypto/ssh/exceptions', pqJSON('POST', { type, subject: name, reason: r, days: d === '' ? null : /^[0-9]{1,9}$/.test(d) ? Number(d) : d }));
      done();
    } catch (err) { msg.textContent = err.message; msg.className = 'st-failed small'; }
  }, 'btn sm pri'), pqBtn('Cancel', () => box.remove(), 'btn sm ghost'), msg);
  return box;
}

/* The line on a host's panel (type 'host') or a device's card (type 'device'). Returns its element at once and fills it in. */
function pqKexLine(type, name) {
  const box = sfNode('div', { class: 'pq-kex stack', 'data-kex-subject': `${type}:${name}` });
  const draw = (st, note) => {
    const line = pqT('p', pqLineText(st), `${pqLineClass(st)} small`);
    const acts = sfNode('div', { class: 'row wrap' });
    const out = pqT('span', note || '', 'muted small');
    if (pqCan('scans.run') && pqCan(type === 'host' ? 'hosts.view' : 'devices.view')) {
      acts.append(pqBtn('Check now', async () => {
        out.textContent = 'Checking…';
        try {
          const got = await (await api('/api/crypto/ssh/probe', pqJSON('POST', { type, subject: name }))).json();
          draw(got, got.probe && got.probe.error ? `The probe: ${got.probe.error}` : 'Checked.');
        } catch (err) { out.textContent = err.message; out.className = 'st-failed small'; }
      }));
    }
    if (pqCan('settings.manage') && st && st.status !== 'pq' && !st.exception) {
      acts.append(pqBtn('Grant exception', () => { if (!box.querySelector('.pq-grant')) box.append(pqGrantForm(type, name, load)); }, 'btn sm ghost'));
    }
    acts.append(out);
    box.replaceChildren(line, acts);
  };
  const load = async () => {
    try { draw(await (await api(`/api/crypto/ssh/${type}/${encodeURIComponent(name)}`)).json()); }
    catch (err) { box.replaceChildren(pqT('p', `Key exchange: ${err.message}`, 'muted small')); }
  };
  box.append(pqT('p', 'Key exchange: …', 'muted small'));
  load();
  return box;
}

/* Admin → Controller maintenance: the policy, every exception (remove), and adding one. Returns a card, or null without security.view. */
async function pqPolicyCard(reload) {
  if (!pqCan('security.view')) return null;
  let o;
  try { o = await (await api('/api/crypto/ssh')).json(); } catch (err) {
    return sfNode('div', { class: 'card stack' }, pqT('h3', 'SSH key exchange'), pqT('p', err.message, 'st-failed'));
  }
  const again = reload || (() => {});
  const manage = pqCan('settings.manage');
  const msg = pqT('span', '', 'muted small');
  const fail = (err) => { msg.textContent = err.message; msg.className = 'st-failed small'; };
  const modeSel = sfNode('select', { 'aria-label': 'SSH key exchange policy', disabled: !manage },
    new Option('Strict: post-quantum only, except where an exception says (default)', 'strict'),
    new Option('Prefer: post-quantum first, then classical, for every host', 'prefer'));
  modeSel.value = o.policy;
  const save = manage ? pqBtn('Save policy', async () => {
    try { await pqStepped('/api/crypto/ssh/policy', pqJSON('PUT', { mode: modeSel.value })); again(); } catch (err) { fail(err); }
  }, 'btn sm pri') : null;
  const exRows = (o.exceptions || []).map((ex) => sfNode('tr', {},
    sfNode('td', {}, ex.subject_type), sfNode('td', {}, sfNode('code', {}, ex.subject)),
    sfNode('td', {}, ex.reason, ex.shared_with && ex.shared_with.length ? pqT('div', pqSharedText(ex.shared_with), 'st-warn small') : '',
      ex.orphan ? pqT('div', `No ${ex.subject_type} of this name is known any more: remove it, or a new machine of that name is reached under it.`, 'st-failed small') : '',
      ex.no_effect && ex.advice ? pqT('div', ex.advice.join(' '), 'st-failed small') : '',
      ex.beside_note ? pqT('div', ex.beside_note, 'st-warn small') : ''),
    sfNode('td', {}, `${ex.granted_by}, ${pqDay(ex.granted_at)}`),
    sfNode('td', ex.expired ? { class: 'st-failed' } : {}, ex.expires_at ? `${ex.expired ? 'expired ' : ''}${pqDay(ex.expires_at)}` : 'no expiry'),
    sfNode('td', {}, manage ? pqBtn('Remove', async () => {
      if (!(await confirmDialog({ title: `Remove the exception of ${ex.subject}?`, body: 'Under the strict policy, the controller then reaches it with post-quantum key exchange only, or not at all.', confirm: 'Remove', danger: true }))) return;
      try { await pqStepped(`/api/crypto/ssh/exceptions/${encodeURIComponent(ex.subject_type)}/${encodeURIComponent(ex.subject)}`, { method: 'DELETE' }); again(); } catch (err) { fail(err); }
    }, 'btn ghost sm') : '')));
  const exTable = exRows.length ? sfNode('table', { class: 'pq-exceptions' },
    sfNode('thead', {}, sfNode('tr', {}, ...['Kind', 'Name', 'Reason', 'Granted', 'Expires', ''].map((h) => sfNode('th', {}, h)))),
    sfNode('tbody', {}, ...exRows)) : pqT('p', 'No exceptions.', 'muted small');
  const counts = {};
  for (const s of o.subjects || []) counts[s.status] = (counts[s.status] || 0) + 1;
  const summary = Object.entries(counts).map(([k, n]) => `${n} ${PQ_STATUS[k] || k}`).join(' · ');
  /* Check all runs on the server in the background; this reads its progress from GET /api/crypto/ssh until it ends, then draws again.
     Its counts are of hosts and devices together, so an account that may not see both is told only whether it runs. */
  const allNote = pqT('span', '', 'muted small');
  const allText = (p) => {
    if (p.count === undefined) return p.running ? 'Checking every host and device…' : 'The last check of all has ended.';
    return (p.running ? `Checking ${p.done} of ${p.count}…` : `Last check of all: ${p.done} of ${p.count} read, ${p.errors} without an answer`
      + (p.skipped ? `, ${p.skipped} not reached in time` : '') + (p.error ? ` (${p.error})` : '') + '.')
      + (p.truncated ? ` ${p.truncated} more than the ${p.count} checked at once: check them one by one, or from the shell.` : '');
  };
  const follow = () => setTimeout(async () => {
    try {
      const p = (await (await api('/api/crypto/ssh')).json()).probe_all;
      if (p && p.running) { allNote.textContent = allText(p); follow(); } else again();
    } catch (err) { fail(err); }
  }, 3000);
  if (o.probe_all) { allNote.textContent = allText(o.probe_all); if (o.probe_all.running) follow(); }
  const checkAll = pqCan('scans.run') && pqCan('devices.view') ? pqBtn('Check all', async () => {
    try {
      const got = await (await api('/api/crypto/ssh/probe', pqJSON('POST', { all: true }))).json();
      allNote.textContent = allText(got.probe_all);
      follow();
    } catch (err) { fail(err); }
  }) : null;
  let add = null;
  /* Only the kinds this account may see (the route refuses the others): a host or an address with hosts.view, a device with devices.view. */
  const kinds = [pqCan('hosts.view') && new Option('Host', 'host'), pqCan('devices.view') && new Option('Network device', 'device'),
    pqCan('hosts.view') && new Option('Address of a host not scanned yet', 'address')].filter(Boolean);
  if (manage && kinds.length) {
    const type = sfNode('select', { 'aria-label': 'Kind' }, ...kinds);
    const hint = pqCan('hosts.view') ? (pqCan('devices.view') ? 'host or device name, or an IP or DNS name' : 'host name, or an IP or DNS name') : 'device name';
    const name = sfNode('input', { type: 'text', placeholder: hint, 'aria-label': 'Name or address' });
    add = sfNode('div', { class: 'row wrap' }, type, name, pqBtn('Grant exception…', () => {
      if (!name.value.trim()) { fail(new Error(`give a ${hint}`)); return; }
      add.after(pqGrantForm(type.value, name.value.trim(), again));
    }, 'btn sm'));
  }
  return sfNode('div', { class: 'card stack', id: 'pq-ssh-card' },
    pqT('h3', 'SSH key exchange'),
    pqT('p', `Every SSH connection the controller opens, from here and from host to host, uses post-quantum key exchange (${(o.pq_kex || []).join(', ')}). `
      + (o.controller && o.controller.error && !(o.controller.pq || []).length
        ? `This controller could not run ssh -Q kex (${o.controller.error}), so no SSH connection is made until it can.`
        : `This controller's ssh offers ${(o.controller && o.controller.pq || []).join(', ') || 'none of them: it needs OpenSSH 9.0 or later'}.`), 'muted small'),
    sfNode('div', { class: 'row wrap' }, modeSel, save, msg),
    summary ? pqT('p', summary, 'small') : null,
    checkAll || o.probe_all ? sfNode('div', { class: 'row wrap' }, checkAll, allNote) : null,
    pqT('h4', 'Exceptions'),
    pqT('p', 'A host or device with an exception is reached with post-quantum key exchange first, then classical. A reason is required. '
      + 'A host the controller has not scanned yet takes one for its address, which becomes the host\'s at its first scan. Where machines share an '
      + 'address and port, an exception widens it only when every one of them has one.', 'muted small'),
    exTable, add);
}

