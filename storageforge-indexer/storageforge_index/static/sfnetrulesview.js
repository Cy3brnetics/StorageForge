'use strict';
/* The storage network's access rules and its Traffic tab (accessrules.py), two views of Infrastructure → storage network, beside
   the network itself (sfnetview.js, which draws the tabs and calls sfrRules and sfrTraffic). The rules are edited here as a draft, in the
   order they are tried, and saved whole; the first that matches decides and nothing matching is refused. The rules StorageForge needs for
   itself are generated and shown, never edited. Nothing here reaches a host: Save a plan makes one, deployed from Changes with its
   rollback timer. Every string goes through t() (locales/en.json); names, addresses and rules reach the page as text only.
   Loaded after sfnetview.js, whose helpers it uses. */

const SFR = { draft: null, saved: '', lists: [], members: [], findings: [] };
const SFR_DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

function sfrSplit(text) { return String(text || '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean); }
function sfrJoin(list) { return (list || []).join(', '); }
function sfrWhen(m) {
  const days = (m.days || []).length ? m.days.map((d) => t(`sfr.day.${d}`)).join(', ') : t('sfr.every_day');
  return m.hours ? t('sfr.when', { days, hours: m.hours }) : days;
}
function sfrWhat(m) {
  if (!m.protocol) return t('sfr.any_protocol');
  return (m.ports || []).length ? `${m.protocol} ${m.ports.join(', ')}` : m.protocol;
}
function sfrFrom(m) { return (m.source || []).length ? m.source.join(', ') : t('sfr.anyone'); }
function sfrAction(a) { return sfNode('span', { class: a === 'deny' ? 'st-failed' : 'st-ok' }, t(`sfr.action.${a}`)); }
function sfrDirty() { return JSON.stringify(SFR.draft) !== SFR.saved; }

/* A rule in a dialog: the fields as text, checked by the server when the rules are saved. */
async function sfrRuleDialog(rule) {
  const m = (rule && rule.match) || {};
  const f = await formDialog({
    title: rule ? t('sfr.edit.title') : t('sfr.add.title'), confirm: rule ? t('sfr.edit.confirm') : t('sfr.add.confirm'), body: t('sfr.edit.body'),
    fields: [
      { name: 'action', label: t('sfr.f.action'), value: rule ? rule.action : 'allow', placeholder: 'allow or deny', required: true, maxlength: 10 },
      { name: 'source', label: t('sfr.f.source'), value: sfrJoin(m.source), placeholder: '10.0.20.0/24, @office, member:nas, any', maxlength: 2000 },
      { name: 'to', label: t('sfr.f.to'), value: sfrJoin(m.to), placeholder: t('sfr.f.to.ph'), maxlength: 2000 },
      { name: 'protocol', label: t('sfr.f.protocol'), value: m.protocol || '', placeholder: 'tcp, udp, icmp or any', maxlength: 5 },
      { name: 'ports', label: t('sfr.f.ports'), value: sfrJoin(m.ports), placeholder: '2049, 111, 8000-8100', maxlength: 400 },
      { name: 'days', label: t('sfr.f.days'), value: sfrJoin(m.days), placeholder: 'mon, tue, wed, thu, fri', maxlength: 60 },
      { name: 'hours', label: t('sfr.f.hours'), value: m.hours || '', placeholder: '08:00-18:00', maxlength: 11 },
      { name: 'comment', label: t('sfr.f.comment'), value: (rule && rule.comment) || '', placeholder: t('sfr.f.comment.ph'), maxlength: 200 },
    ],
  });
  if (!f) return null;
  const match = {};
  for (const k of ['source', 'to', 'ports', 'days']) if (sfrSplit(f[k]).length) match[k] = sfrSplit(f[k]);
  if (f.protocol.trim() && f.protocol.trim() !== 'any') match.protocol = f.protocol.trim().toLowerCase();
  if (f.hours.trim()) match.hours = f.hours.trim();
  const out = { action: f.action.trim().toLowerCase(), match };
  if (f.comment.trim()) out.comment = f.comment.trim();
  return out;
}

function sfrRuleRows(may, redraw) {
  const rows = SFR.draft.map((r, i) => {
    const m = r.match || {};
    const acts = sfNode('span', { class: 'row wrap' });
    if (may) {
      const move = (to) => { const [x] = SFR.draft.splice(i, 1); SFR.draft.splice(to, 0, x); redraw(); };
      acts.append(
        button(t('sfr.up'), () => move(i - 1), 'btn ghost sm'), button(t('sfr.down'), () => move(i + 1), 'btn ghost sm'),
        button(t('sfr.edit'), async () => { const n = await sfrRuleDialog(r); if (n) { SFR.draft[i] = n; redraw(); } }, 'btn ghost sm'),
        button(t('sfr.remove'), () => { SFR.draft.splice(i, 1); redraw(); }, 'btn ghost sm'));
      acts.children[0].disabled = i === 0;
      acts.children[1].disabled = i === SFR.draft.length - 1;
    }
    return [String(i + 1), sfrAction(r.action), sfrFrom(m), (m.to || []).length ? m.to.join(', ') : t('sfr.every_member'), sfrWhat(m), sfrWhen(m), r.comment || '', acts];
  });
  return rows;
}

/* What the network needs for itself, shown first and never editable: they come before every rule here. */
function sfrOwn() {
  return sfNode('details', { id: 'sfr-own' }, sfNode('summary', {}, t('sfr.own.h')),
    sfNode('ul', { class: 'list' }, ['established', 'ssh', 'agent', 'echo', 'operators', 'icmp'].map((k) => sfNode('li', {}, t(`sfr.own.${k}`)))),
    sfNode('p', { class: 'muted small' }, t('sfr.own.after')));
}

async function sfrSaveRules(out) {
  try {
    const r = await (await api('/api/access-rules/rules/sfnet', jsonOpts('PUT', { rules: SFR.draft }))).json();
    SFR.draft = r.rules;
    SFR.saved = JSON.stringify(r.rules);
    SFR.findings = r.findings || [];
    out.replaceChildren(sfNode('span', { class: 'st-ok' }, t('sfr.saved')));
    return true;
  } catch (err) { out.replaceChildren(sfNode('span', { class: 'st-failed' }, sfnErr(err))); return false; }
}

async function sfrTest(form, out) {
  const v = (n) => form.querySelector(`[name=${n}]`).value.trim();
  const packet = { to: v('to'), source: v('source'), protocol: v('protocol') || 'tcp' };
  if (v('port')) packet.port = v('port');
  if (v('day')) packet.day = v('day');
  if (v('time')) packet.time = v('time');
  try {
    const r = await (await postJSON('/api/access-rules/evaluate', { scope: 'sfnet', rules: SFR.draft, packet })).json();
    const why = r.self ? t('sfr.test.own', { name: r.name }) : r.default ? t('sfr.test.default') : t('sfr.test.rule', { n: r.rule });
    out.replaceChildren(sfrAction(r.action), document.createTextNode(` ${why}`));
  } catch (err) { out.replaceChildren(sfNode('span', { class: 'st-failed' }, sfnErr(err))); }
}

function sfrTester() {
  const input = (name, label, ph, size = 14) => sfNode('label', {}, `${label} `, sfNode('input', { name, type: 'text', placeholder: ph, size, autocomplete: 'off', spellcheck: false }));
  const to = sfNode('select', { name: 'to' }, SFR.members.map((h) => sfNode('option', { value: h }, h)));
  const out = sfNode('p', { id: 'sfr-test-out', role: 'status' });
  const form = sfNode('form', { id: 'sfr-test', class: 'row wrap' },
    sfNode('label', {}, `${t('sfr.test.to')} `, to), input('source', t('sfr.test.from'), '10.203.0.5'), input('protocol', t('sfr.f.protocol'), 'tcp', 5),
    input('port', t('sfr.test.port'), '2049', 6), input('day', t('sfr.test.day'), 'mon', 4), input('time', t('sfr.test.time'), '14:30', 6));
  form.append(button(t('sfr.test.go'), () => sfrTest(form, out), 'btn sm'));
  form.addEventListener('submit', (ev) => { ev.preventDefault(); sfrTest(form, out); });
  return sfNode('section', { class: 'stack', 'aria-labelledby': 'sfr-test-h' }, sfNode('h3', { id: 'sfr-test-h' }, t('sfr.test.h')),
    sfNode('p', { class: 'muted small' }, t('sfr.test.lede')), form, out);
}

function sfrListsSection(may) {
  const box = sfNode('section', { id: 'sfr-lists', class: 'stack', 'aria-labelledby': 'sfr-lists-h' }, sfNode('h3', { id: 'sfr-lists-h' }, t('sfr.lists.h')),
    sfNode('p', { class: 'muted small' }, t('sfr.lists.lede')));
  const edit = async (l) => {
    const f = await formDialog({ title: l ? t('sfr.list.edit', { name: l.name }) : t('sfr.list.add'), confirm: t('sfr.list.save'), body: t('sfr.list.body'),
      fields: [...(l ? [] : [{ name: 'name', label: t('sfr.list.name'), placeholder: 'home-addresses', required: true, maxlength: 40 }]),
        { name: 'entries', label: t('sfr.list.entries'), value: l ? l.entries.join('\n') : '', multiline: true, rows: 6, placeholder: '192.168.10.0/24\n10.0.0.1-10.0.0.9' },
        { name: 'comment', label: t('sfr.f.comment'), value: l ? l.comment : '', maxlength: 200 }] });
    if (!f) return false;
    await api(`/api/access-rules/lists/${encodeURIComponent(l ? l.name : f.name.trim())}`, jsonOpts('PUT', { entries: sfrSplit(f.entries), comment: f.comment }));
  };
  if (SFR.lists.length) {
    box.append(infTable([t('sfr.list.name'), t('sfr.list.entries'), t('sfr.f.comment'), t('sfr.col.actions')], SFR.lists.map((l) => [
      sfNode('code', {}, `@${l.name}`), l.entries.length ? l.entries.join(', ') : sfNode('span', { class: 'muted' }, t('sfr.list.empty')), l.comment,
      may ? sfNode('span', { class: 'row wrap' }, sfnAct(t('sfr.edit'), t('sfr.list.edit', { name: l.name }), () => edit(l)),
        sfnAct(t('sfr.remove'), t('sfr.list.remove.tip'), async () => {
          if (!await confirmDialog({ title: t('sfr.list.remove', { name: l.name }), confirm: t('sfr.remove'), danger: true, body: t('sfr.list.remove.body') })) return false;
          await api(`/api/access-rules/lists/${encodeURIComponent(l.name)}`, { method: 'DELETE' });
        })) : ''])));
  } else box.append(sfNode('p', { class: 'muted' }, t('sfr.lists.none')));
  if (may) box.append(sfNode('div', { class: 'row wrap' }, sfnAct(t('sfr.list.add'), t('sfr.list.add.tip'), () => edit(null), 'btn sm')));
  return box;
}

function sfrPlanSection(d) {
  const out = sfNode('span', { id: 'sfr-plan-out', role: 'status' });
  const roll = sfNode('input', { id: 'sfr-rollback', type: 'number', min: 1, max: 9999, value: 10, required: true, inputmode: 'numeric', size: 5 });
  const pick = sfNode('select', { id: 'sfr-preview-host', 'aria-label': t('sfr.preview.pick') }, d.plan_hosts.map((h) => sfNode('option', { value: h }, h)));
  const pre = sfNode('pre', { id: 'sfr-preview', class: 'mono small', hidden: true });
  const box = sfNode('section', { id: 'sfr-plan', class: 'stack', 'aria-labelledby': 'sfr-plan-h' }, sfNode('h3', { id: 'sfr-plan-h' }, t('sfr.plan.h')),
    sfNode('p', { class: 'muted small' }, t('sfr.plan.lede')));
  if (can('plans.edit')) {
    box.append(sfNode('div', { class: 'row wrap' }, sfNode('label', { for: 'sfr-rollback' }, `${t('sfr.plan.rollback')} `, roll),
      button(t('sfr.plan.save'), async () => {
        if (sfrDirty()) { out.replaceChildren(sfNode('span', { class: 'st-warn' }, t('sfr.plan.unsaved'))); return; }
        try {
          const r = await (await postJSON('/api/sfnet/rules/plan', { rollback: Number(roll.value) })).json();
          out.replaceChildren(sfNode('span', {}, tn('sfr.plan.made', r.tasks, { name: r.name })),
            typeof loadChanges === 'function' ? button(t('sfr.plan.open'), () => { showTab('changes'); loadChanges(r.plan_id); }, 'btn sm') : '');
        } catch (err) { out.replaceChildren(sfNode('span', { class: 'st-failed' }, sfnErr(err))); }
      }, 'btn'), out));
  }
  if (d.plan_hosts.length) {
    box.append(sfNode('div', { class: 'row wrap' }, pick, button(t('sfr.preview.go'), async () => {
      try {
        const r = await getJSON(`/api/sfnet/rules/preview?host=${encodeURIComponent(pick.value)}`);
        pre.textContent = r.text;
        pre.hidden = false;
      } catch (err) { pre.textContent = sfnErr(err); pre.hidden = false; }
    }, 'btn ghost sm')), pre);
  }
  return box;
}

/* The Rules tab: the rules in order (a draft until saved), the rule lists, a what-if, and the plan. */
async function sfrRules(content) {
  const d = await getJSON('/api/access-rules?scope=sfnet');
  SFR.draft = d.rules.map((r) => { const c = { ...r }; delete c.key; return c; });    // key is the counters' name for a rule, not part of it
  SFR.saved = JSON.stringify(SFR.draft);
  SFR.lists = d.lists;
  SFR.members = d.members;
  SFR.findings = d.findings;
  const may = can('security.manage');
  const out = sfNode('span', { id: 'sfr-save-out', role: 'status' });
  const table = sfNode('div', { id: 'sfr-rules' });
  const found = sfNode('div', { id: 'sfr-findings' });
  const drawFindings = () => found.replaceChildren(SFR.findings.length
    ? sfNode('ul', { class: 'list' }, SFR.findings.map((f) => sfNode('li', { 'data-code': f.code }, sfNode('span', { class: f.level === 'warn' ? 'st-warn' : 'muted' }, f.text))))
    : sfNode('p', { class: 'st-ok small' }, t('sfr.findings.none')));
  const redraw = () => {
    table.replaceChildren(SFR.draft.length
      ? infTable(['#', t('sfr.col.action'), t('sfr.col.from'), t('sfr.col.to'), t('sfr.col.what'), t('sfr.col.when'), t('sfr.f.comment'), t('sfr.col.actions')], sfrRuleRows(may, redraw))
      : sfNode('p', { class: 'muted' }, t('sfr.rules.none')));
    if (sfrDirty()) out.replaceChildren(sfNode('span', { class: 'st-warn' }, t('sfr.unsaved')));
  };
  redraw();
  drawFindings();
  const tools = may ? sfNode('div', { class: 'row wrap' },
    button(t('sfr.add'), async () => { const n = await sfrRuleDialog(null); if (n) { SFR.draft.push(n); redraw(); } }, 'btn ghost sm'),
    button(t('sfr.save'), async () => { if (await sfrSaveRules(out)) { redraw(); drawFindings(); } }, 'btn'), out) : null;
  content.replaceChildren(
    sfNode('p', { class: 'muted' }, t('sfr.lede')),
    sfrOwn(),
    sfNode('section', { class: 'stack', 'aria-labelledby': 'sfr-rules-h' }, sfNode('h3', { id: 'sfr-rules-h' }, t('sfr.rules.h')), table, tools,
      sfNode('p', { class: 'muted small' }, t('sfr.rules.after'))),
    sfNode('section', { class: 'stack', 'aria-labelledby': 'sfr-findings-h' }, sfNode('h3', { id: 'sfr-findings-h' }, t('sfr.findings.h')), found),
    sfrTester(), sfrListsSection(may), sfrPlanSection(d));
}

/* The Traffic tab: who talks to whom and on which port, what was dropped and from where, rules that matched nothing for 30 days. */
async function sfrTraffic(content) {
  const d = await getJSON('/api/sfnet/traffic');
  const when = (ts) => (ts ? timeEl(ts) : sfNode('span', { class: 'muted' }, t('sfr.never')));
  const ruleName = (f) => (f.self ? t(`sfr.own.short.${f.self}`) : f.edge ? t(`sfr.edge.${f.edge}`) : f.operator ? t(`sfr.operator.${f.operator}`) : f.default ? t('sfr.default_deny') : f.gone ? t('sfr.gone')
    : t('sfr.rule_n', { n: f.rule }));
  const talk = d.talk.length
    ? infTable([t('sfr.col.from'), t('sfr.col.to'), t('sfr.col.packets'), t('sfr.col.bytes'), t('sfr.col.last')],
      d.talk.map((x) => [x.from, x.to, String(x.packets), fmtBytes(x.bytes), when(x.last_hit)]))
    : sfNode('p', { class: 'muted' }, t('sfr.talk.none'));
  const flows = d.flows.length
    ? infTable([t('sfr.col.member'), t('sfr.col.rule'), t('sfr.col.action'), t('sfr.col.from'), t('sfr.col.what'), t('sfr.col.packets'), t('sfr.col.bytes'), t('sfr.col.last')],
      d.flows.map((f) => [f.host, ruleName(f), f.action ? sfrAction(f.action) : '', f.source ? f.source.join(', ') : '',
        f.protocol ? sfrWhat({ protocol: f.protocol === 'any' ? '' : f.protocol, ports: f.ports }) : '', String(f.packets), fmtBytes(f.bytes), when(f.last_hit)]))
    : sfNode('p', { class: 'muted' }, t('sfr.flows.none'));
  const dropped = d.dropped.length
    ? infTable([t('sfr.col.from'), t('sfr.col.to'), t('sfr.col.what'), t('sfr.col.count'), t('sfr.col.last')],
      d.dropped.map((x) => [x.source_member ? `${x.source_member} (${x.source})` : x.source, x.host, `${x.protocol || ''} ${x.port == null ? '' : x.port}`.trim(),
        String(x.count), timeEl(x.last)]))
    : sfNode('p', { class: 'muted' }, t('sfr.dropped.none', { days: d.days }));
  const unmatched = d.unmatched.length
    ? sfNode('ul', { class: 'list' }, d.unmatched.map((f) => sfNode('li', {}, f.text)))
    : sfNode('p', { class: 'muted' }, t('sfr.unmatched.none'));
  const sec = (id, kids) => sfNode('section', { id: `sfr-${id}`, class: 'stack', 'aria-labelledby': `sfr-${id}-h` }, sfNode('h3', { id: `sfr-${id}-h` }, t(`sfr.${id}.h`)), ...kids);
  content.replaceChildren(
    sfNode('p', { class: 'muted' }, t('sfr.traffic.lede', { rate: d.log_rate })),
    sec('talk', [sfNode('p', { class: 'muted small' }, t('sfr.talk.lede')), talk]),
    sec('flows', [sfNode('p', { class: 'muted small' }, t('sfr.flows.lede')), flows]),
    sec('dropped', [sfNode('p', { class: 'muted small' }, t('sfr.dropped.lede', { days: d.days })), dropped]),
    sec('unmatched', [unmatched]));
}
