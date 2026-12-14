'use strict';
/* Management gateways (mgmtgw.py), a section of the private network's Network tab: each management subnet, the members on its LAN
   that carry it (a primary and a standby), the ports they forward to, and the BMCs on it with their checklists. Listing takes
   security.view; every change takes security.manage and a fresh second factor. Loaded after sfnetview.js, whose helpers it uses. */

function mgwMark(ok) {
  if (ok === true) return sfNode('span', { class: 'st-ok' }, t('mgw.check.ok'));
  if (ok === false) return sfNode('span', { class: 'st-warn' }, t('mgw.check.no'));
  return sfNode('span', { class: 'muted' }, t('mgw.check.unknown'));
}

function mgwGateway(s, g, mayEdit) {
  const acts = sfNode('span', { class: 'row wrap' });
  if (mayEdit && !g.active) {
    acts.append(sfnAct(t('mgw.failover'), t('mgw.failover.title', { host: g.host }), async () => {
      const yes = await confirmDialog({ title: t('mgw.failover.confirm', { subnet: s.subnet, host: g.host }), confirm: t('mgw.failover'), body: t('mgw.failover.body') });
      if (!yes) return false;
      await postJSON('/api/sfnet/gateways/failover', { subnet: s.subnet, to: g.host });
    }));
  }
  if (mayEdit) {
    acts.append(sfnAct(t('mgw.gateway.remove'), t('mgw.gateway.remove.title', { host: g.host }), async () => {
      const yes = await confirmDialog({ title: t('mgw.gateway.remove.confirm', { host: g.host, subnet: s.subnet }), confirm: t('mgw.gateway.remove'), danger: true,
        body: s.gateways.length > 1 ? t('mgw.gateway.remove.body') : t('mgw.gateway.remove.last') });
      if (!yes) return false;
      await postJSON('/api/sfnet/gateways/remove', { subnet: s.subnet, gateway: g.host });
    }));
  }
  const rules = g.rules === true ? sfNode('span', { class: 'st-ok' }, t('mgw.rules.on')) : g.rules === false ? sfNode('span', { class: 'st-warn' }, t('mgw.rules.off'))
    : sfNode('span', { class: 'muted' }, t('mgw.rules.unknown'));
  return [g.host, g.active ? sfNode('strong', {}, t('mgw.role.active')) : t('mgw.role.standby'),
    g.lan_seen ? `${g.lan} (${g.lan_iface})` : sfNode('span', { class: 'st-warn' }, t('mgw.lan.unseen', { lan: g.lan || '' })), rules, acts];
}

function mgwBmc(s, b, mayEdit) {
  const list = sfNode('ul', { class: 'list small' }, b.checklist.map((c) => {
    const li = sfNode('li', {}, mgwMark(c.ok), ' ', sfNode('span', {}, c.text));
    if (c.item === 'probe' && c.at) li.append(' ', sfNode('span', { class: 'muted' }, t('mgw.check.probed', { who: c.by || '' }), ' ', timeEl(c.at)));
    else if (!c.auto && (c.ok || c.contradicted)) li.append(' ', sfNode('span', { class: 'muted' }, t('mgw.check.by', { who: c.by || '' }), ' ', timeEl(c.at)));
    if (c.seen) li.append(' ', sfNode('span', { class: c.ok === false ? 'st-warn' : 'muted' }, t(c.contradicted ? 'mgw.check.contradicted' : 'mgw.check.seen', { text: c.seen })));
    if (!c.auto && mayEdit) {
      li.append(' ', sfnAct(c.ok ? t('mgw.check.untick') : t('mgw.check.tick'), c.text, async () => {
        await postJSON('/api/sfnet/gateways/bmc', { subnet: s.subnet, address: b.address, item: c.item, done: !c.ok });
      }));
    }
    return li;
  }));
  const acts = mayEdit ? sfNode('span', { class: 'row wrap' },
    sfnAct(t('mgw.bmc.probe'), t('mgw.bmc.probe.title', { address: b.address }), async () => {
      await postJSON('/api/sfnet/gateways/bmc', { subnet: s.subnet, address: b.address, probe: true });
      notify(t('mgw.bmc.probe.done', { address: b.address }));
    }),
    sfnAct(t('mgw.bmc.remove'), t('mgw.bmc.remove.title', { address: b.address }), async () => {
      const yes = await confirmDialog({ title: t('mgw.bmc.remove.confirm', { address: b.address }), confirm: t('mgw.bmc.remove'), danger: true });
      if (!yes) return false;
      await postJSON('/api/sfnet/gateways/bmc', { subnet: s.subnet, address: b.address, remove: true });
    })) : '';
  return [b.name || b.address, b.address, (b.ports || []).join(', '), list, acts];
}

function mgwAddBmc(s) {
  return sfnAct(t('mgw.bmc.add'), t('mgw.bmc.add.title', { subnet: s.subnet }), async () => {
    const f = await formDialog({ title: t('mgw.bmc.add.h', { subnet: s.subnet }), body: t('mgw.bmc.add.body'),
      fields: [{ name: 'address', label: t('mgw.bmc.address'), required: true, maxlength: 15 },
        { name: 'name', label: t('mgw.bmc.name'), maxlength: 60 },
        { name: 'ports', label: t('mgw.bmc.ports'), value: '443, 623', maxlength: 80 }],
      confirm: t('mgw.bmc.add') });
    if (!f) return false;
    await postJSON('/api/sfnet/gateways/bmc', { subnet: s.subnet, address: f.address, name: f.name, ports: f.ports });
  }, 'btn sm');
}

function mgwSubnet(s, mayEdit, members) {
  const head = sfNode('h4', {}, s.name ? `${s.subnet} · ${s.name}` : s.subnet);
  const warn = s.warnings.length ? sfNode('ul', { class: 'list' }, s.warnings.map((w) => sfNode('li', { 'data-level': w.level },
    sfNode('span', { class: w.level === 'crit' ? 'st-failed' : 'st-warn' }, w.text)))) : null;
  const ports = sfNode('p', { class: 'muted small' }, t('mgw.ports', { tcp: s.tcp.join(', ') || '-', udp: s.udp.join(', ') || '-' }));
  const route = s.controller_route ? sfNode('p', { class: 'small' }, mgwMark(s.controller_route.ok), ' ', t('mgw.route'), ' ', s.controller_route.text) : null;
  const box = sfNode('div', { class: 'stack' }, head, warn, ports, route,
    infTable([t('mgw.col.gateway'), t('mgw.col.role'), t('mgw.col.lan'), t('mgw.col.rules'), t('mgw.col.actions')], s.gateways.map((g) => mgwGateway(s, g, mayEdit))));
  if (s.bmcs.length) box.append(sfNode('h5', {}, t('mgw.bmcs')), infTable([t('mgw.col.bmc'), t('mgw.col.address'), t('mgw.col.ports'), t('mgw.col.checklist'), t('mgw.col.actions')], s.bmcs.map((b) => mgwBmc(s, b, mayEdit))));
  if (mayEdit) {
    const row = sfNode('div', { class: 'row wrap' }, mgwAddBmc(s));
    if (s.gateways.length < 2) row.append(mgwAdd(members, s.subnet));
    row.append(sfnAct(t('mgw.subnet.remove'), t('mgw.subnet.remove.title', { subnet: s.subnet }), async () => {
      const yes = await confirmDialog({ title: t('mgw.subnet.remove.confirm', { subnet: s.subnet }), confirm: t('mgw.subnet.remove'), danger: true, body: t('mgw.subnet.remove.body') });
      if (!yes) return false;
      await postJSON('/api/sfnet/gateways/remove', { subnet: s.subnet });
    }));
    box.append(row);
  }
  return box;
}

function mgwAdd(members, subnet) {
  const hint = members.map((m) => `${m.host}: ${m.lan.join(', ') || '-'}`).join('\n');
  return sfnAct(subnet ? t('mgw.gateway.second') : t('mgw.subnet.add'), subnet ? t('mgw.gateway.second.title', { subnet }) : t('mgw.subnet.add.title'), async () => {
    const fields = [{ name: 'gateway', label: t('mgw.field.gateway'), required: true, maxlength: 253 }];
    if (!subnet) {
      fields.unshift({ name: 'subnet', label: t('mgw.field.subnet'), required: true, maxlength: 18, placeholder: '192.168.88.0/24' });
      fields.push({ name: 'name', label: t('mgw.field.name'), maxlength: 60 });
    }
    const f = await formDialog({ title: subnet ? t('mgw.gateway.second.h', { subnet }) : t('mgw.subnet.add.h'), body: `${t('mgw.subnet.add.body')}\n\n${hint}`, fields,
      confirm: t('mgw.add') });
    if (!f) return false;
    await postJSON('/api/sfnet/gateways', { subnet: subnet || f.subnet, gateway: f.gateway, name: f.name || undefined });
    notify(t('mgw.added'));
  }, 'btn sm');
}

async function mgwSection() {
  if (!can('security.view')) return null;
  const box = sfNode('section', { id: 'mgw', class: 'stack', 'aria-labelledby': 'mgw-h' }, sfNode('h3', { id: 'mgw-h' }, t('mgw.h')),
    sfNode('p', { class: 'muted' }, t('mgw.lede')));
  let d;
  try { d = await getJSON('/api/sfnet/gateways'); } catch (err) { box.append(sfNode('p', { class: 'st-failed' }, sfnErr(err))); return box; }
  const mayEdit = can('security.manage');
  if (d.controller_link) box.append(sfNode('p', { class: 'muted' }, t('mgw.link_note')));
  box.append(...(d.subnets.length ? d.subnets.map((s) => mgwSubnet(s, mayEdit, d.members)) : [sfNode('p', { class: 'muted' }, t('mgw.none'))]));
  if (mayEdit) {
    const out = sfNode('span', { id: 'mgw-plan-out', role: 'status' });
    const roll = sfNode('input', { id: 'mgw-rollback', type: 'number', min: 1, max: 9999, value: 10, inputmode: 'numeric' });
    const save = button(t('mgw.plan'), async () => {
      try {
        const r = await (await postJSON('/api/sfnet/gateways/plan', { rollback: roll.value })).json();
        if (!r.plan_id) { out.replaceChildren(sfNode('span', { class: 'st-ok' }, t('mgw.plan.none'))); return; }
        out.replaceChildren(sfNode('span', {}, t('mgw.plan.saved', { name: r.name, n: r.tasks }), ' '),
          ...(r.warnings || []).map((w) => sfNode('span', { class: 'st-warn' }, w.text, ' ')),
          typeof loadChanges === 'function' ? button(t('mgw.plan.open'), () => { showTab('changes'); loadChanges(r.plan_id); }, 'btn sm') : '');
      } catch (err) { out.replaceChildren(sfNode('span', { class: 'st-failed' }, sfnErr(err))); }
    }, 'btn sm');
    box.append(sfNode('div', { class: 'row wrap' }, mgwAdd(d.members, null), sfNode('label', { for: 'mgw-rollback' }, t('mgw.rollback'), ' ', roll), save, out));
  }
  return box;
}
