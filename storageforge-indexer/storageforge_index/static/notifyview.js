'use strict';
/* The notification center (roadmap section 12, notifications.py): every open alert in one list, critical first, one row per host and kind.
   Each can be acknowledged; what can be ignored can be snoozed or muted, and what cannot says so in place of the buttons. Text from hosts
   reaches the page through textContent only. Loaded after kernel.js and chrome.js. */

const NT = { host: '', kind: '', level: '', hkind: '', event: '', offset: 0, q: '', data: null };
const NT_LEVEL = { crit: t('nt.level.crit'), warn: t('nt.level.warn'), info: t('nt.level.info') };
const NT_EVENT = Object.fromEntries(['opened', 'escalated', 'resolved', 'acknowledged', 'unacknowledged', 'snoozed', 'unsnoozed', 'fix-prepared', 'undo-prepared'].map((e) => [e, t(`nt.event.${e}`)]));
const NT_WHY = t('nt.why');

const ntNotifChip = sfNotificationChip(document.getElementById('notifchip'), () => { showTab('notifications'); }, () => can('deploy.view'), 1800);

/* fn returns false when the person cancelled its dialog: nothing changed, so the list is not drawn again under them. */
function ntAct(label, title, fn) {
  const b = sfNode('button', { type: 'button', class: 'btn ghost sm', title }, label);
  sfOnClick(b, async () => {
    try { if (await fn() === false) return; } catch (e) { notify(e.message, 'error'); }
    await loadNotifications(); ntNotifChip();
  });
  return b;
}

function ntItem(x) {
  const may = can('notifications.manage'), key = encodeURIComponent(x.key).replace(/%2F/g, '/').replace(/%3A/g, ':');
  const acts = [];
  if (may) {
    acts.push(x.acked ? ntAct(t('nt.unack'), t('nt.unack.tip'), () => api(`/api/notifications/ack/${key}`, { method: 'DELETE' }))
      : ntAct(t('nt.ack'), t('nt.ack.tip'), async () => {
        const f = await formDialog({ title: t('nt.ack'), body: x.title, fields: [{ name: 'note', label: t('nt.ack.note'), maxlength: 500 }], confirm: t('nt.ack') });
        if (!f) return false;
        await postJSON(`/api/notifications/ack/${key}`, { note: f.note });
      }));
    if (x.ignorable && !x.quiet) {
      const hours = sfNode('select', { 'aria-label': t('nt.snooze.for', { title: x.title }) }, [['1', tn('nt.hours', 1)], ['8', tn('nt.hours', 8)], ['24', tn('nt.days', 1)], ['168', tn('nt.days', 7)], ['720', tn('nt.days', 30)]].map(([v, label]) => sfNode('option', { value: v }, label)));
      acts.push(hours, ntAct(t('nt.snooze'), t('nt.snooze.tip'), async () => {
        const f = await formDialog({ title: t('nt.snooze.title', { time: hours.options[hours.selectedIndex].text }), body: x.title,
          fields: [{ name: 'note', label: t('nt.note.optional'), maxlength: 500 }], confirm: t('nt.snooze') });
        if (!f) return false;
        await postJSON(`/api/notifications/snooze/${key}`, { hours: Number(hours.value), ...(f.note ? { note: f.note } : {}) });
      }));
      acts.push(ntAct(t('nt.mute.button'), t('nt.mute.tip'), async () => {
        const f = await formDialog({ title: t('nt.mute.title', { kind: x.kind, host: x.host || t('nt.everyhost') }), body: t('nt.mute.body'),
          fields: [{ name: 'note', label: t('nt.mute.why'), maxlength: 500 }, { name: 'days', label: t('nt.mute.days'), inputmode: 'numeric' }], confirm: t('nt.mute') });
        if (!f) return false;
        await postJSON('/api/notifications/mutes', { host: x.host || '*', kind: x.kind, note: f.note, ...(f.days ? { days: Number(f.days) } : {}) });
      }));
    }
    if (x.snoozed_until) acts.push(ntAct(t('nt.unsnooze'), t('nt.unsnooze.tip'), () => api(`/api/notifications/snooze/${key}`, { method: 'DELETE' })));
  }
  // A fix is a change plan made ready: it opens in Changes, where its report is read and its deploy takes the password. Its way back is another.
  const open = (plan) => { showTab('changes'); loadChanges(plan); };
  const fix = [];
  if (x.fix && can('plans.edit')) {
    if (x.fix.plan) {
      const see = sfNode('button', { type: 'button', class: 'btn ghost sm', title: t('nt.fix.open.tip') }, t('nt.fix.open', { plan: x.fix.plan }));
      see.addEventListener('click', () => open(x.fix.plan));
      const back = sfNode('button', { type: 'button', class: 'btn ghost sm', title: x.fix.undo }, t('nt.fix.back'));
      sfOnClick(back, async () => { try { const r = await (await postJSON(`/api/notifications/undo/${x.fix.plan}`, {})).json(); open(r.plan); } catch (e) { notify(e.message, 'error'); } });
      fix.push(see, back);
    } else {
      const make = sfNode('button', { type: 'button', class: 'btn sm', title: t('nt.fix.make.tip') }, t('nt.fix.make', { label: x.fix.label }));
      sfOnClick(make, async () => { try { const r = await (await postJSON(`/api/notifications/fix/${key}`, {})).json(); open(r.plan); } catch (e) { notify(e.message, 'error'); } });
      fix.push(make);
    }
  }
  // the host's lines from an hour before it opened (hostlogsview.js)
  const logs = x.host && can('hostlogs.view') && typeof hlLinkEl === 'function' ? hlLinkEl(x.host, t('nt.hostlogs', { host: x.host }), { from: x.first_at - 3600, small: true }) : null;
  if (logs) acts.push(logs);
  const cls = x.level === 'crit' ? 'st-failed' : x.level === 'warn' ? 'st-warn' : '';
  return sfNode('li', { 'data-key': x.key },
    sfNode('span', cls ? { class: cls } : {}, x.title),
    x.message ? sfNode('span', { class: 'm' }, x.message) : null,
    sfNode('span', { class: 'm' }, t('nt.opensince', { level: NT_LEVEL[x.level] }), timeEl(x.first_at),
      x.acked ? (x.acked.note ? t('nt.onit.note', { by: x.acked.by, note: x.acked.note }) : t('nt.onit', { by: x.acked.by })) : '',
      x.snoozed_until ? t('nt.snoozeduntil') : '', x.snoozed_until ? timeEl(x.snoozed_until) : null, x.muted ? t('nt.muted') : ''),
    !x.ignorable ? sfNode('span', { class: 'm' }, NT_WHY) : null,
    x.fix ? sfNode('span', { class: 'm' }, t('nt.fix.can', { label: x.fix.label, undo: x.fix.undo })) : null,
    fix.length ? sfNode('span', { class: 'row wrap' }, fix) : null,
    acts.length ? sfNode('span', { class: 'row wrap' }, acts) : null);
}

function ntGroups(groups) {
  return groups.map((g) => sfNode('section', { class: `nt-group nt-l-${g.level}` },
    sfNode('h3', {}, g.host ? t('nt.group.host', { level: NT_LEVEL[g.level], kind: g.kind, host: g.host }) : t('nt.group', { level: NT_LEVEL[g.level], kind: g.kind }), g.count > 1 ? sfNode('span', { class: 'cnt' }, ` × ${g.count}`) : null),
    sfMoreList(g.items, ntItem, { limit: 3, label: t('nt.ofthiskind'), tag: 'ul', className: 'list' })));
}

async function loadNotifications() {
  const q = new URLSearchParams();
  for (const k of ['host', 'kind', 'level']) if (NT[k]) q.set(k, NT[k]);
  let d;
  try { d = await getJSON(`/api/notifications?${q}`); } catch (e) { document.getElementById('nt-groups').replaceChildren(sfNode('p', { class: 'st-failed' }, e.message)); return; }
  NT.data = d;
  const fill = (id, values, first) => {
    const sel = document.getElementById(id), keep = sel.value;
    sel.replaceChildren(sfNode('option', { value: '' }, first), ...values.map((v) => sfNode('option', { value: v }, v)));
    sel.value = values.includes(keep) ? keep : '';
  };
  fill('nt-host', d.hosts, t('nt.allhosts')); fill('nt-kind', d.kinds, t('nt.everykind'));
  const c = d.counts;
  document.getElementById('nt-count').textContent = d.total ? t('nt.count', { total: d.total, crit: c.crit, warn: tn('chip.notify.warnings', c.warn), info: c.info }) : t('nt.count.none');
  document.getElementById('nt-groups').replaceChildren(...ntGroups(d.groups));
  const quiet = d.quiet.reduce((n, g) => n + g.count, 0);
  document.getElementById('nt-quiet-box').hidden = !quiet && !d.mutes.length;
  document.getElementById('nt-quiet-sum').textContent = t('nt.quiet', { n: quiet });
  document.getElementById('nt-quiet').replaceChildren(...ntGroups(d.quiet));
  document.getElementById('nt-mutes').replaceChildren(d.mutes.length ? sfNode('h3', {}, t('nt.mutes')) : '', sfNode('ul', { class: 'list' }, d.mutes.map((m) => sfNode('li', {},
    sfNode('span', {}, t('nt.mute.on', { kind: m.kind, host: m.host === '*' ? t('nt.everyhost') : m.host })),
    sfNode('span', { class: 'm' }, t('nt.by', { by: m.by }), m.note ? `: ${m.note}` : '', m.until ? t('nt.until') : t('nt.untilremoved'), m.until ? timeEl(m.until) : null),
    can('notifications.manage') ? ntAct(t('nt.mute.remove'), t('nt.mute.remove.tip'), () => api(`/api/notifications/mutes/${m.id}`, { method: 'DELETE' })) : null))));
  if (document.getElementById('nt-history-box').open) ntHistory(false);
}

async function ntHistory(more) {
  NT.offset = more ? NT.offset + 50 : 0;
  const q = new URLSearchParams({ limit: '50', offset: String(NT.offset) });
  if (NT.q) q.set('q', NT.q);
  if (NT.host) q.set('host', NT.host);
  if (NT.hkind) q.set('kind', NT.hkind);
  if (NT.event) q.set('event', NT.event);
  const list = document.getElementById('nt-history');
  try {
    const d = await getJSON(`/api/notifications/history?${q}`);
    const hkindSel = document.getElementById('nt-hkind');
    if (hkindSel && Array.isArray(d.kinds)) {
      const keep = NT.hkind;
      hkindSel.replaceChildren(sfNode('option', { value: '' }, t('nt.everykind')), ...d.kinds.map((v) => sfNode('option', { value: v }, v)));
      hkindSel.value = d.kinds.includes(keep) ? keep : '';
    }
    const rows = d.events.map((e) => sfNode('li', {}, sfNode('span', {}, e.title),
      sfNode('span', { class: 'm' }, timeEl(e.at), ` · ${NT_EVENT[e.event] || e.event}${e.actor ? t('nt.byactor', { actor: e.actor }) : ''}${e.note ? `: ${e.note}` : ''} · ${NT_LEVEL[e.level] || e.level}${e.host ? ` · ${e.host}` : ''}`)));
    if (more) list.append(...rows); else list.replaceChildren(...(rows.length ? rows : [sfNode('li', { class: 'muted' }, t('nt.history.none'))]));
    document.getElementById('nt-older').hidden = !d.more;
  } catch (e) { list.replaceChildren(sfNode('li', { class: 'st-failed' }, e.message)); }
}

for (const k of ['host', 'kind', 'level']) document.getElementById(`nt-${k}`).addEventListener('change', (ev) => { NT[k] = ev.target.value; loadNotifications(); });
document.getElementById('nt-hkind')?.addEventListener('change', (ev) => { NT.hkind = ev.target.value; ntHistory(false); });
document.getElementById('nt-hevent')?.addEventListener('change', (ev) => { NT.event = ev.target.value; ntHistory(false); });
document.getElementById('nt-history-box').addEventListener('toggle', (ev) => { if (ev.target.open) ntHistory(false); });
document.getElementById('nt-older').addEventListener('click', () => ntHistory(true));
let ntTyping = 0;
document.getElementById('nt-hq').addEventListener('input', (ev) => { NT.q = ev.target.value.trim(); clearTimeout(ntTyping); ntTyping = setTimeout(() => ntHistory(false), 250); });
document.addEventListener('sf:notifications', () => {
  if (!document.getElementById('tab-notifications')?.hidden && !document.querySelector('dialog[open]')) loadNotifications();
});
