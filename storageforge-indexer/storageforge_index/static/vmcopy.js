'use strict';
/* Shared libvirt VM copy form and libvirt network/pool tables for Infra -> Workloads (infraview.js) and /workloads (workloads.js).
   Copy always uses POST /api/vm/copy/preview and POST /api/vm/copy (the vm-send / vm-define change-plan pair). DOM APIs only. */

function wlLvTable(heads, rows) {
  const table = document.createElement('table');
  const tr = document.createElement('tr');
  for (const h of heads) tr.append(text('th', h));
  const head = document.createElement('thead'); head.append(tr);
  const body = document.createElement('tbody');
  for (const row of rows) {
    const r = document.createElement('tr');
    for (const [i, c] of row.entries()) {
      const td = document.createElement('td');
      td.dataset.label = heads[i];
      td.append(c instanceof Node ? c : document.createTextNode(c == null ? '' : String(c)));
      r.append(td);
    }
    body.append(r);
  }
  table.append(head, body);
  const wrap = document.createElement('div'); wrap.className = 'inf-table'; wrap.append(table);
  return wrap;
}

function wlLibvirtBits(mask) {
  return String(mask || '').split('.').reduce((n, o) => n + ((Number(o) >>> 0).toString(2).match(/1/g) || []).length, 0) || '';
}

/* Networks and storage pools of a libvirt host, each with the steps that change or remove it, and a new one. */
function wlLibvirtView(host, lv, onStage) {
  const box = el('div', { class: 'stack' });
  const edit = typeof onStage === 'function' && can('plans.edit');
  const stage = (label, type, params, cls = 'btn ghost sm') => button(label, () => onStage(type, host, params), cls);
  const yes = (v) => (v == null ? '?' : v ? 'yes' : 'no');
  const nets = (lv && lv.networks) || [];
  const pools = (lv && lv.pools) || [];
  const cidr = (n) => (n.address ? `${n.address}/${/^\d+$/.test(n.netmask || '') ? n.netmask : wlLibvirtBits(n.netmask)}` : '');
  box.append(el('div', { class: 'row' }, text('h4', 'libvirt networks'), edit ? stage('New network…', 'libvirt-network', { mode: 'nat', autostart: true }, 'btn sm') : ''),
    wlLvTable(['Network', 'Kind', 'Address', 'DHCP', 'Bridge', 'Up', 'At boot', ''], nets.map((n) => [
      el('span', { class: 'mono' }, n.name), n.mode || '', cidr(n), n.dhcp || '', n.bridge || '', yes(n.active), yes(n.autostart),
      edit ? el('div', { class: 'row' }, stage('Change…', 'libvirt-network', { name: n.name, mode: n.mode, bridge: n.mode === 'bridge' ? n.bridge : '',
        address: cidr(n), dhcp: n.dhcp || '', autostart: !!n.autostart }),
      stage('Remove…', 'libvirt-network', { name: n.name, state: 'absent' })) : ''])));
  box.append(el('div', { class: 'row' }, text('h4', 'Storage pools'), edit ? stage('New pool…', 'libvirt-pool', { type: 'dir', autostart: true }, 'btn sm') : ''),
    wlLvTable(['Pool', 'Kind', 'Folder or source', 'Free', 'Up', 'At boot', ''], pools.map((p) => [
      el('span', { class: 'mono' }, p.name), p.type || '', el('span', { class: 'mono' }, p.path || p.source || ''),
      p.available != null ? `${fmtBytes(p.available)} of ${fmtBytes(p.capacity)}` : '', yes(p.active), yes(p.autostart),
      edit ? el('div', { class: 'row' }, stage('Change…', 'libvirt-pool', { name: p.name, type: p.type, path: p.type === 'dir' ? p.path : '', source: p.type !== 'dir' ? p.source || '' : '', autostart: !!p.autostart }),
        stage('Remove…', 'libvirt-pool', { name: p.name, state: 'absent' })) : ''])));
  return box;
}

/* Copy a VM as it is to another libvirt host: two steps, a send of its disks here and the VM defined there from this reading. */
async function vmCopyRender(container, host, w, { onOpenPlan = null, onClose = null } = {}) {
  if (!can('plans.edit')) return;
  const { hosts } = await getJSON('/api/workloads/libvirt');
  const target = el('select', {}, ...(hosts || []).map((h) => new Option(h.host === host ? `${h.host} (beside it, as a new VM)` : h.host, h.host)));
  const pool = el('select', {});
  const fillPools = () => {
    const h = (hosts || []).find((x) => x.host === target.value);
    pool.replaceChildren(...((h && h.pools) || []).filter((p) => p.type === 'dir').map((p) => new Option(`${p.name} (${p.path})`, p.name)));
  };
  const asName = el('input', { type: 'text', class: 'mono', placeholder: w.name, autocomplete: 'off', spellcheck: 'false' });
  target.addEventListener('change', () => { fillPools(); if (target.value === host && asName.value === '') asName.value = `${w.name}-copy`; });
  const tick = (label, on) => { const i = el('input', { type: 'checkbox' }); i.checked = on; return [i, el('label', { class: 'check' }, i, label)]; };
  const [live, liveL] = tick('While it runs: from a disk-only snapshot, merged back after', w.state === 'running');
  const [start, startL] = tick('Start the copy', false), [macs, macsL] = tick('Keep its MAC addresses (run only one of the two)', false);
  const out = el('div', { class: 'stack' });
  const body = () => ({ source: host, name: w.name, target: target.value, as: asName.value.trim(), pool: pool.value, live: live.checked, start: start.checked, keep_macs: macs.checked });
  const labelOf = (r, t, i) => (typeof taskTitle === 'function' ? taskTitle(t) : ((r.check && r.check.tasks && r.check.tasks[i] && r.check.tasks[i].title) || t.type));
  const show = (r) => {
    const items = r.check.tasks.flatMap((t, i) => t.items.map((x) => el('li', {}, text('b', `${i ? 'There' : 'Here'}, ${x.level}: `, x.level === 'crit' ? 'st-failed' : x.level === 'warn' ? 'st-warn' : 'muted'), x.text)));
    return [el('ol', {}, ...r.plan.tasks.map((t, i) => el('li', {}, labelOf(r, t, i), text('span', ` (on ${t.host})`, 'muted')))), el('ul', { class: 'small' }, ...items)];
  };
  const preview = button('Preview', async () => {
    try { out.replaceChildren(...show(await (await postJSON('/api/vm/copy/preview', body())).json())); } catch (err) { out.replaceChildren(text('p', err.message, 'st-failed')); }
  }, 'btn sm');
  const save = button('Save the plan', async () => {
    try {
      const r = await (await postJSON('/api/vm/copy', body())).json();
      out.replaceChildren(text('p', `Saved change plan #${r.id}. Deploy it from Changes: each disk goes by a send of its own, which a script run by hand cannot make.`, 'st-ok'), ...show(r),
        typeof onOpenPlan === 'function' ? button('Open it in Changes', () => onOpenPlan(r.id), 'btn sm') : '');
    } catch (err) { out.replaceChildren(text('p', err.message, 'st-failed')); }
  }, 'btn pri sm');
  fillPools();
  const rowEnd = el('div', { class: 'row end' }, typeof onClose === 'function' ? button('Close', onClose, 'btn ghost sm') : null, preview, save);
  container.replaceChildren(el('div', { class: 'stack card stageform' },
    el('div', { class: 'row' }, el('b', {}, `Copy VM ${w.name} from ${host}`)),
    text('p', 'A plan of two steps: here each disk is sent and checked on both ends, there the VM is defined from what this reading says of it, with the same vCPUs, memory, firmware, disks and networks. Nothing runs until the plan is deployed.', 'muted small'),
    el('label', { class: 'field col' }, el('span', {}, 'To host'), target), el('label', { class: 'field col' }, el('span', {}, 'Into the pool'), pool),
    el('label', { class: 'field col' }, el('span', {}, 'Name of the copy (optional)'), asName),
    el('div', { class: 'row wrap' }, liveL, startL, macsL), rowEnd, out));
  target.focus();
}
