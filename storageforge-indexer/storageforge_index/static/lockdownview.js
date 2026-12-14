'use strict';
/* The lockdown, the Lockdown tab of Infrastructure → storage network (lockdown.py, /api/lockdown): SSH and the administration panels
   answering only over the private network, observe first. Each member's row says what was planned, what its last reading shows,
   since when it observes, and how many sources it would cut. A host's details list every precondition (its preflight), who would
   have been cut per source and port with a button to exempt one, the fixes the controller proposes for what depends on the ports
   (cluster peers, a tailnet interface, move jobs, API connections), its exemptions and its break-glass record, and the typed
   acknowledgements; for a host under lockdown, its findings, its lifeline, its exposure check and what a person does when the
   private network is down (its runbook and break-glass method). Enforce goes the canary first, then small batches; Unlock all
   takes every lockdown off, the last enforced first. Every change asks for the second factor again and is audited; a plan goes
   to Changes. The last section is this controller's own web UI (stage D): offered only once an operator device is confirmed over the
   private network and the link can lock the UI where it runs; a lock is started here, confirmed from an operator device over the
   private network before its deadline (or taken away by itself), and taken off. Every string goes through t() (locales/en.json);
   names and addresses reach the page as text only. Loaded after sfnetview.js, whose helpers it uses. */

const LKD = { host: null, pf: {}, sel: new Set() };

function lkdWhen(ts) { return ts ? timeEl(ts) : sfNode('span', { class: 'muted' }, t('lock.never')); }

function lkdMode(h) {
  const on = h.on_host == null ? t('lock.on.unknown') : t(`lock.on.${h.on_host}`);
  const cls = h.on_host === 'observe' || h.on_host === 'enforce' ? 'st-ok' : h.on_host == null ? 'muted' : '';
  const crit = h.findings.filter((f) => f.level === 'crit').length;
  return sfNode('span', {}, t(`lock.mode.${h.mode}`), ' · ', sfNode('span', { class: cls }, on), h.pending ? sfNode('span', { class: 'st-warn' }, ' ', t('lock.pending')) : '',
    h.local_off ? sfNode('span', { class: 'st-failed' }, ' ', t('lock.local_off')) : '', h.canary ? sfNode('span', { class: 'muted' }, ' ', t('lock.canary')) : '',
    h.findings.length ? sfNode('span', { class: crit ? 'st-failed' : 'st-warn' }, ' ', t('lock.findings.n', { n: h.findings.length })) : '');
}

function lkdObserving(h) {
  if (!h.observe_since) return sfNode('span', { class: 'muted' }, t('lock.not_observing'));
  return sfNode('span', { class: h.observe_ready ? 'st-ok' : '' }, lkdWhen(h.observe_since), ' ', t(h.observe_ready ? 'lock.ready' : 'lock.hours', { hours: h.observe_hours }));
}

function lkdCut(h) {
  const open = h.would_cut.sources.filter((s) => !s.exempt);
  return open.length ? sfNode('span', { class: 'st-warn' }, t('lock.cut.n', { n: open.length })) : sfNode('span', { class: 'muted' }, t('lock.cut.none'));
}

async function lkdRollback(title, body) {
  const f = await formDialog({ title, body, confirm: t('lock.plan.confirm'), fields: [
    { name: 'rollback', label: t('lock.rollback'), value: '10', inputmode: 'numeric', validate: (v) => (/^[1-9]\d{0,3}$/.test(v) ? '' : t('lock.rollback.bad')) }] });
  return f && f.rollback;
}

// mode observe, enforce or off (off: lockdown.off_plan, reverse canary order, confirmed over the private network; hosts ['*']: all).
// over 'lan': the off of a host the private network does not reach, over its LAN once its SSH answers there (after a console unlock)
async function lkdPlan(hosts, mode, over) {
  const key = over === 'lan' ? 'offlan' : mode;
  const rollback = await lkdRollback(hosts[0] === '*' ? t('lock.unlock_all.title') : t(`lock.plan.${key}.title`, { hosts: hosts.join(', ') }), t(`lock.plan.${key}.body`));
  if (!rollback) return false;
  try {
    const made = await postJSON('/api/lockdown/plan', over ? { hosts, mode, rollback, over } : { hosts, mode, rollback });
    notify(t('lock.plan.saved', { name: made.name }), 'ok');
  } catch (err) {
    const why = (err.body && err.body.refusals) || [];
    notify(why.length ? why.map((r) => r.text).join(' · ') : sfnErr(err), 'error');
  }
  return true;
}

async function lkdExempt(host, entry) {
  const f = await formDialog({ title: t('lock.exempt.title', { host }), body: t('lock.exempt.body'), confirm: t('lock.exempt.confirm'), fields: [
    { name: 'why', label: t('lock.exempt.why'), value: entry.why || '', maxlength: 200, required: true, validate: (v) => (v.length >= 3 ? '' : t('lock.exempt.why.short')) }] });
  if (!f) return false;
  await postJSON(`/api/lockdown/${encodeURIComponent(host)}/fix`, { fix: { type: 'exempt', entry: { ...entry, why: f.why } } });
  return true;
}

async function lkdAck(host, what, acks) {
  const want = acks[what].replace('{host}', host);
  const f = await formDialog({ title: t(`lock.ack.${what}.title`), body: t(`lock.ack.${what}.body`, { text: want }), confirm: t('lock.ack.confirm'), fields: [
    { name: 'typed', label: t('lock.ack.typed', { text: want }), required: true, validate: (v) => (v === want ? '' : t('lock.ack.exact', { text: want })) }] });
  if (!f) return false;
  await postJSON(`/api/lockdown/${encodeURIComponent(host)}/ack`, { what, typed: f.typed });
  return true;
}

async function lkdBreakglass(h) {
  const f = await formDialog({ title: t('lock.bg.title', { host: h.host }), body: t('lock.bg.body'), confirm: t('lock.bg.confirm'), fields: [
    { name: 'kind', label: t('lock.bg.kind'), placeholder: t('lock.bg.kind.ph'), required: true,
      validate: (v) => (['hypervisor', 'bmc', 'physical'].includes(v) ? '' : t('lock.bg.kind.bad')) },
    { name: 'where', label: t('lock.bg.where'), placeholder: t('lock.bg.where.ph'), maxlength: 253 },
    { name: 'note', label: t('lock.bg.note'), maxlength: 200 },
    { name: 'reachable', label: t('lock.bg.reachable'), type: 'checkbox' }] });
  if (!f) return false;
  const e = f.kind === 'hypervisor' ? { kind: 'hypervisor', host: f.where, note: f.note }
    : f.kind === 'bmc' ? { kind: 'bmc', address: f.where, reachable: f.reachable, note: f.note } : { kind: 'physical', note: f.note };
  await postJSON(`/api/lockdown/${encodeURIComponent(h.host)}`, { breakglass: [...h.breakglass, e] });
  return true;
}

function lkdExemptText(e) {
  return `${e.iface ? t('lock.exempt.iface', { iface: e.iface }) : e.cidr} · ${e.ports.length ? e.ports.join(', ') : t('lock.ports.all')} · ${e.why}`;
}

// a fix keeps the permission its own page asks for: a move step plans.edit, an API connection keys.manage (routes_lockdown.py)
function lkdMayFix(fix) { return fix.type === 'moves' ? can('plans.edit') : fix.type === 'apiconn' ? can('keys.manage') : true; }

async function lkdDetails(h, d, may) {
  const host = h.host, sec = (id, kids) => sfNode('section', { id: `lkd-${id}`, class: 'stack', 'aria-labelledby': `lkd-${id}-h` }, sfNode('h4', { id: `lkd-${id}-h` }, t(`lock.${id}.h`)), ...kids);
  const pf = LKD.pf[host];
  const forEnforce = h.mode === 'observe' || h.mode === 'enforce';
  const check = sfnAct(t(forEnforce ? 'lock.check.enforce' : 'lock.check'), t('lock.check.title'), async () => {
    LKD.pf[host] = await getJSON(`/api/lockdown/${encodeURIComponent(host)}/preflight${forEnforce ? '?mode=enforce' : ''}`);
  }, 'btn sm');
  const checks = pf ? sfNode('ul', { class: 'list' }, pf.checks.map((c) => sfNode('li', { 'data-level': c.level },
    sfNode('span', { class: c.level === 'ok' ? 'st-ok' : c.level === 'warn' ? 'st-warn' : 'st-failed' }, t(`lock.level.${c.level}`)), ' ', c.text)))
    : sfNode('p', { class: 'muted' }, t('lock.check.none'));
  const deps = pf ? (pf.dependents.length ? infTable([t('lock.col.what'), t('lock.col.state'), ''], pf.dependents.map((x) => [x.text,
    sfNode('span', { class: x.resolved ? 'st-ok' : 'st-warn' }, t(x.resolved ? 'lock.dep.done' : 'lock.dep.open')),
    may && x.fix && !x.resolved && lkdMayFix(x.fix) ? sfnAct(t(`lock.fix.${x.fix.type}`), t('lock.fix.title'), async () => {
      if (x.fix.type === 'exempt') return lkdExempt(host, x.fix.entry);
      await postJSON(`/api/lockdown/${encodeURIComponent(host)}/fix`, { fix: x.fix });
      delete LKD.pf[host];
      return true;
    }) : '']))
    : sfNode('p', { class: 'muted' }, t('lock.dep.none'))) : sfNode('p', { class: 'muted' }, t('lock.check.none'));
  const src = h.would_cut.sources;
  const cut = src.length ? infTable([t('lock.col.source'), t('lock.col.port'), t('lock.col.count'), t('lock.col.who'), t('lock.col.last'), ''], src.map((s) => [
    s.iface ? `${s.source} (${s.iface})` : s.source, String(s.port), String(s.count), t(`lock.kind.${s.kind}`, { name: s.name }), lkdWhen(s.last),
    s.exempt ? sfNode('span', { class: 'muted' }, t('lock.exempted'))
      : may && s.kind !== 'controller' && s.kind !== 'self' ? sfnAct(t('lock.exempt'), t('lock.exempt.title', { host }), () => lkdExempt(host,
        s.kind === 'tailnet' && s.iface ? { iface: s.iface, ports: [] } : { cidr: s.source, ports: [s.port] })) : '']))
    : sfNode('p', { class: 'muted' }, t(h.would_cut.loaded ? 'lock.cut.empty' : 'lock.cut.unloaded'));
  const counters = Object.keys(h.would_cut.counters).length
    ? sfNode('p', { class: 'muted small' }, t('lock.counters', { list: Object.entries(h.would_cut.counters).map(([p, n]) => `${p}: ${n}`).join(' · ') })) : '';
  const exempt = h.exempt.length ? sfNode('ul', { class: 'list' }, h.exempt.map((e, i) => sfNode('li', {}, lkdExemptText(e), ' ',
    may ? sfnAct(t('lock.remove'), t('lock.remove.title'), () => postJSON(`/api/lockdown/${encodeURIComponent(host)}`, { exempt: h.exempt.filter((_, j) => j !== i) })) : '')))
    : sfNode('p', { class: 'muted' }, t('lock.exempt.none'));
  const bg = h.breakglass.length ? sfNode('ul', { class: 'list' }, h.breakglass.map((b, i) => sfNode('li', {}, t(`lock.bg.${b.kind}`, { host: b.host || '', address: b.address || '' }),
    b.note ? ` · ${b.note}` : '', ' ', may ? sfnAct(t('lock.remove'), t('lock.remove.title'), () => postJSON(`/api/lockdown/${encodeURIComponent(host)}`,
      { breakglass: h.breakglass.filter((_, j) => j !== i) })) : '')))
    : sfNode('p', { class: 'st-warn' }, t('lock.bg.none'));
  const acks = Object.keys(d.acks).map((what) => sfNode('p', {}, h.acks[what]
    ? sfNode('span', { class: 'muted' }, t('lock.ack.given', { text: h.acks[what].typed, by: h.acks[what].by }))
    : may ? sfnAct(t(`lock.ack.${what}`), t(`lock.ack.${what}.title`), () => lkdAck(host, what, d.acks)) : ''));
  const life = h.lifeline_state || {}, v = h.verify || {};
  const lifeline = !h.lifeline ? sfNode('p', { class: 'muted' }, t('lock.lifeline.off'))
    : life.open ? sfNode('p', { class: 'st-failed' }, t('lock.lifeline.open'), ' ', lkdWhen(life.open.opened_at))
      : sfNode('p', { class: 'muted' }, t('lock.lifeline.closed'), life.last ? sfNode('span', {}, ' ', t('lock.lifeline.last'), ' ', lkdWhen(life.last.opened_at)) : '');
  const now = sec('now', [
    h.require_sfnet ? sfNode('p', { class: 'st-ok' }, t('lock.require_sfnet')) : '',
    h.mode === 'enforce' ? sfNode('p', { class: v.ok === true ? 'st-ok' : v.ok === false ? 'st-failed' : 'muted' }, t(v.ok === true ? 'lock.verify.ok' : v.ok === false ? 'lock.verify.failed' : 'lock.verify.due')) : '',
    h.findings.length ? sfNode('ul', { class: 'list' }, h.findings.map((f) => sfNode('li', {}, sfNode('span', { class: f.level === 'crit' ? 'st-failed' : 'st-warn' }, f.title), ' · ', f.message)))
      : sfNode('p', { class: 'muted' }, t('lock.findings.none')),
    lifeline,
    sfNode('h5', {}, t('lock.runbook.h')),
    sfNode('ol', { class: 'list' }, h.runbook.map((line) => sfNode('li', {}, line)))]);
  return sfNode('div', { id: 'lkd-details', class: 'stack' },
    sfNode('h3', {}, t('lock.details.h', { host })),
    sfNode('p', { class: 'muted small' }, t('lock.ports', { list: h.ports.join(', ') })),
    now,
    sec('preflight', [sfNode('p', { class: 'muted small' }, t('lock.preflight.lede')), check, checks]),
    sec('cut', [sfNode('p', { class: 'muted small' }, t('lock.cut.lede')), counters, cut]),
    sec('deps', [sfNode('p', { class: 'muted small' }, t('lock.deps.lede')), deps]),
    sec('exempt', [exempt]),
    sec('bg', [sfNode('p', { class: 'muted small' }, t('lock.bg.lede')), bg, may ? sfnAct(t('lock.bg.add'), t('lock.bg.title', { host }), () => lkdBreakglass(h)) : '']),
    sec('acks', acks),
    may && can('plans.edit') ? sfNode('div', { class: 'row wrap' },
      h.mode !== 'enforce' ? sfnAct(t('lock.observe'), t('lock.plan.observe.title', { hosts: host }), () => lkdPlan([host], 'observe'), 'btn sm') : '',
      h.mode === 'observe' && h.member ? sfnAct(t('lock.enforce'), t('lock.plan.enforce.title', { hosts: host }), () => lkdPlan([host], 'enforce'), 'btn sm') : '',
      h.mode !== 'absent' || h.on_host || h.require_sfnet ? sfnAct(t('lock.off'), t('lock.plan.off.title', { hosts: host }), () => lkdPlan([host], 'off'), 'btn ghost sm') : '',
      h.require_sfnet ? sfnAct(t('lock.off_lan'), t('lock.plan.offlan.title', { hosts: host }), () => lkdPlan([host], 'off', 'lan'), 'btn ghost sm') : '') : '');
}

// this controller's own web UI (lockdown.ui_*, /api/lockdown/ui-start, ui-confirm, ui-off): the link locks it, a confirm from an
// operator device over the private network keeps it
async function lkdUiStart() {
  const f = await formDialog({ title: t('lock.ui.start.title'), body: t('lock.ui.start.body'), confirm: t('lock.ui.start.confirm'), fields: [
    { name: 'minutes', label: t('lock.ui.minutes'), value: '10', inputmode: 'numeric', validate: (v) => (/^[1-9]\d{0,2}$/.test(v) && Number(v) <= 120 ? '' : t('lock.ui.minutes.bad')) },
    { name: 'breakglass', label: t('lock.ui.bg.field'), maxlength: 2000 }] });
  if (!f) return false;
  const bg = (f.breakglass || '').split(/[\s,]+/).filter(Boolean);
  try {
    await postJSON('/api/lockdown/ui-start', { minutes: Number(f.minutes), breakglass: bg });
  } catch (err) {
    const why = (err.body && err.body.refusals) || [];
    notify(why.length ? why.map((r) => r.text).join(' · ') : sfnErr(err), 'error');
  }
  return true;
}

function lkdUi(u, may) {
  const phase = sfNode('p', { class: u.phase === 'locked' ? 'st-ok' : u.phase === 'window' ? 'st-warn' : 'muted' }, t(`lock.ui.phase.${u.phase}`),
    u.phase === 'window' && u.deadline ? sfNode('span', {}, ' · ', t('lock.ui.deadline'), ' ', timeEl(u.deadline)) : '');
  const link = u.link ? sfNode('p', { class: 'muted small' }, t('lock.ui.link', { state: u.link.state }),
    u.link.dropped ? sfNode('span', {}, ' · ', t('lock.ui.link.dropped', { n: u.link.dropped })) : '') : '';
  // a refusal that no step on this page can lift (the way this controller is set up) is said first, with the setup that allows the lock
  const setup = (u.refusals || []).find((r) => r.code === 'no-front' || r.code === 'userland-proxy');
  const why = !u.offered && u.phase === 'off' ? sfNode('div', { class: 'stack' },
    setup ? sfNode('p', { class: 'st-warn' }, t(`lock.ui.setup.${setup.code}`)) : '', sfNode('p', { class: 'muted' }, t('lock.ui.not_offered')),
    sfNode('ul', { class: 'list' }, u.refusals.map((r) => sfNode('li', {}, r.text)))) : '';
  const done = u.phase === 'locked' && u.confirmed_by ? sfNode('p', { class: 'muted small' }, t('lock.ui.confirmed', { by: u.confirmed_by, source: u.source || '' })) : '';
  const bg = u.phase !== 'off' ? sfNode('p', { class: 'muted small' }, u.breakglass.length ? t('lock.ui.bg', { list: u.breakglass.join(', ') }) : t('lock.ui.bg.none')) : '';
  const findings = u.findings.length ? sfNode('ul', { class: 'list' }, u.findings.map((f) => sfNode('li', { class: f.level === 'crit' ? 'st-failed' : 'st-warn' }, f.text))) : '';
  const acts = may ? sfNode('div', { class: 'row wrap' },
    u.offered && u.phase !== 'window' ? sfnAct(t('lock.ui.start'), t('lock.ui.start.title'), lkdUiStart, 'btn sm') : '',
    u.phase === 'window' ? sfnAct(t('lock.ui.confirm'), t('lock.ui.confirm.title'), async () => {
      try {
        await postJSON('/api/lockdown/ui-confirm', {});
        notify(t('lock.ui.confirm.done'), 'ok');
      } catch (err) { notify(sfnErr(err), 'error'); }
      return true;
    }, 'btn sm') : '',
    u.phase === 'window' || u.phase === 'locked' ? sfnAct(t('lock.ui.off'), t('lock.ui.off.title'), () => postJSON('/api/lockdown/ui-off', {}), 'btn ghost sm') : '') : '';
  return sfNode('section', { id: 'lkd-ui', class: 'stack', 'aria-labelledby': 'lkd-ui-h' }, sfNode('h3', { id: 'lkd-ui-h' }, t('lock.ui.h')),
    sfNode('p', { class: 'muted small' }, t('lock.ui.lede')), phase, link, done, bg, findings, why, acts);
}

async function lockdownTab(content) {
  const d = await getJSON('/api/lockdown');
  const may = can('security.manage');
  if (!d.hosts.length) { content.replaceChildren(sfNode('p', { class: 'muted' }, t('lock.no_hosts')), d.ui ? lkdUi(d.ui, may) : ''); return; }
  const pick = (h) => {
    const box = sfNode('input', { type: 'checkbox', 'aria-label': t('lock.select', { host: h.host }), checked: LKD.sel.has(h.host) });
    box.addEventListener('change', () => { if (box.checked) LKD.sel.add(h.host); else LKD.sel.delete(h.host); });
    return box;
  };
  const rows = infTable([may ? t('lock.col.pick') : '', t('lock.col.host'), t('lock.col.mode'), t('lock.col.observing'), t('lock.col.cut'), ''], d.hosts.map((h) => [
    may && h.member ? pick(h) : '', h.member ? h.host : sfNode('span', {}, h.host, ' ', sfNode('span', { class: 'muted small' }, t('lock.no_member'))),
    lkdMode(h), lkdObserving(h), lkdCut(h),
    sfnAct(LKD.host === h.host ? t('lock.hide') : t('lock.show'), t('lock.show.title', { host: h.host }), () => { LKD.host = LKD.host === h.host ? null : h.host; })]));
  const picked = (mode) => () => {
    if (!LKD.sel.size) { notify(t('lock.select.none'), 'error'); return false; }
    return lkdPlan([...LKD.sel], mode);
  };
  const locked = d.hosts.some((h) => h.mode !== 'absent' || h.require_sfnet);
  const several = may && can('plans.edit') ? sfNode('div', { class: 'row wrap' },
    sfnAct(t('lock.observe.selected'), t('lock.observe.selected.title'), picked('observe'), 'btn sm'),
    sfnAct(t('lock.enforce.selected'), t('lock.enforce.selected.title'), picked('enforce'), 'btn sm'),
    locked ? sfnAct(t('lock.unlock_all'), t('lock.unlock_all.title'), () => lkdPlan(['*'], 'off'), 'btn ghost sm') : '') : '';
  const shown = d.hosts.find((h) => h.host === LKD.host);
  content.replaceChildren(
    sfNode('p', { class: 'muted' }, t('lock.lede')),
    sfNode('p', { class: 'muted small' }, t('lock.enforce_lede', { size: d.batch_size })),
    d.canary ? sfNode('p', { class: 'muted small' }, t('lock.canary.is', { host: d.canary })) : '',
    d.controller_machine ? sfNode('p', { class: 'muted small' }, t('lock.controller_machine', { host: d.controller_machine })) : '',
    rows, several, shown ? await lkdDetails(shown, d, may) : '', d.ui ? lkdUi(d.ui, may) : '');
}
