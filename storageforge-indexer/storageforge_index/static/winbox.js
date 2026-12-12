'use strict';
/* WinBox / WebFig Network & Firewall Stack GUI for /manage.
   Wraps StorageForge's unified RouterOS DSL, /api/network, /api/firewall, /api/exposure, /api/devices, /api/traffic,
   /api/dsl/compile, /api/dsl/whatif and /api/dsl/stage into dense, flag-annotated WinBox/WebFig tables and dialogs.
   Loaded after manage.js; shares $, el, btn, call, can, MG, TARGETS, setView, table, when, spark, rate.
   Nothing here stages or reports by itself: Stage in Changes and Check & Apply post once, when clicked, and the drawer shows that answer. */

const WB = {
  section: 'firewall',     // interfaces | addresses | routes | firewall | dhcpdns | neighbors
  sub: { interfaces: 'iface', firewall: 'filter' },
  find: '',
  fwChain: '',
  fwAction: '',
  drawer: '',              // '' | 'preview' | 'whatif' | 'apply'
  applyResult: null,       // { target, kind, draft, res, err }: the one answer a click on Stage or Check & Apply got
  shownTarget: null,       // the machine the view was last drawn for: another one closes the apply drawer
  previewTarget: '',
  fleet: null,
  cache: {},               // host -> { net, fw, exp, dev, traffic, at }
};

const WB_NAV = [
  { group: 'Firewall Stack', items: [
    ['interfaces', 'Interfaces', 'L2 · NICs, Bridges, VLANs, Bonds, WG', 'devices.view'],
    ['addresses', 'IP → Addresses', 'IPv4 & IPv6 interface addresses', 'devices.view'],
    ['routes', 'IP → Routes', 'Routing table & gateways', 'devices.view'],
    ['firewall', 'IP → Firewall', 'Filter rules, NAT, Address Lists & Exposure', 'devices.view'],
    ['dhcpdns', 'IP → DHCP & DNS', 'DNS resolvers, DHCP clients & leases', 'devices.view'],
    ['neighbors', 'IP → Neighbors', 'ARP / NDP & LLDP / CDP discovery', 'devices.view'],
  ] },
  { group: 'Topology & Discovery', items: [
    ['map', 'Network Map', 'Interactive host, subnet, firewall & flow map', 'map.view'],
    ['scan', 'Network Scan', 'Opt-in nmap discovery linked to fleet', 'netscan.view'],
  ] },
];

const WB_TITLES = {
  interfaces: ['Interfaces', 'Physical NICs, bridges, VLANs, bonds, WireGuard and interface rates from the last reading.'],
  addresses: ['IP → Addresses', 'IPv4 and IPv6 addresses assigned per interface.'],
  routes: ['IP → Routes', 'Kernel and device routing table, gateways and metrics.'],
  firewall: ['IP → Firewall', 'Filter rules, NAT / port forwards, address lists and live port exposure.'],
  dhcpdns: ['IP → DHCP & DNS', 'DNS resolvers, DHCP clients, leases and persistent interface configuration.'],
  neighbors: ['IP → Neighbors / ARP', 'Live ARP / NDP neighbor table and discovered L2/L3 peers.'],
};

/* ── Staged RouterOS DSL lines (2-way synced with MG.draft / Compose) ── */
function wbDraftText() {
  if (!MG.draft) MG.draft = sfRecall('sf.compose.draft', '', MG.me?.username) || '';
  return MG.draft === EXAMPLE ? '' : (MG.draft || '');
}
function wbSetDraft(text) {
  MG.draft = text || '';
  sfStash('sf.compose.draft', MG.draft, MG.me?.username);
}
function wbParseLine(raw, idx) {
  const line = String(raw || '').trim();
  if (!line || line.startsWith('#') || !line.startsWith('/')) return null;
  const m = line.match(/^\/([a-z0-9-]+(?:\s+[a-z0-9-]+)*?)\s+(add|set)\s+(.*)$/);
  if (!m) return { idx, raw: line, path: '', verb: '', attrs: {} };
  const attrs = {};
  const re = /([A-Za-z.][\w.-]*)=(?:"([^"]*)"|([^\s"]*))/g;
  let tok;
  while ((tok = re.exec(m[3])) !== null) attrs[tok[1]] = tok[2] !== undefined ? tok[2] : tok[3];
  return { idx, raw: line, path: m[1].replace(/\s+/g, ' '), verb: m[2], attrs };
}
function wbStagedLines() {
  const out = [];
  wbDraftText().split('\n').forEach((raw, idx) => {
    const p = wbParseLine(raw, idx);
    if (p) out.push(p);
  });
  return out;
}
function wbFormatStmt(path, verb, attrs) {
  const parts = [];
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || String(v).trim() === '') continue;
    const s = String(v).trim();
    parts.push(k === 'comment' || k === 'log-prefix' || /\s/.test(s) ? `${k}="${s.replace(/["\\]/g, '')}"` : `${k}=${s}`);
  }
  return `/${path} ${verb} ${parts.join(' ')}`.trim();
}
function wbAppendStmt(path, verb, attrs) {
  const stmt = wbFormatStmt(path, verb, attrs);
  const cur = wbDraftText().replace(/\s*$/, '');
  wbSetDraft(cur ? `${cur}\n${stmt}\n` : `${stmt}\n`);
  toast(`Staged: ${stmt}`);
  openWinBox(WB.section, false);
}
function wbRemoveStaged(lineIdx) {
  const lines = wbDraftText().split('\n');
  lines.splice(lineIdx, 1);
  wbSetDraft(lines.join('\n').replace(/^\n+|\n+$/g, '') + (lines.some((l) => l.trim()) ? '\n' : ''));
  openWinBox(WB.section, false);
}
function wbReplaceStaged(lineIdx, path, verb, attrs) {
  const lines = wbDraftText().split('\n');
  const stmt = wbFormatStmt(path, verb, attrs);
  lines[lineIdx] = stmt;
  wbSetDraft(lines.join('\n').replace(/\s*$/, '') + '\n');
  toast(`Updated: ${stmt}`);
  openWinBox(WB.section, false);
}
function wbMoveStaged(lineIdx, dir) {
  const all = wbStagedLines();
  const me = all.find((x) => x.idx === lineIdx);
  if (!me) return;
  const peers = all.filter((x) => x.path === me.path);
  const pos = peers.findIndex((x) => x.idx === lineIdx);
  const swap = peers[pos + dir];
  if (!swap) return;
  const lines = wbDraftText().split('\n');
  const tmp = lines[me.idx];
  lines[me.idx] = lines[swap.idx];
  lines[swap.idx] = tmp;
  wbSetDraft(lines.join('\n').replace(/\s*$/, '') + '\n');
  openWinBox(WB.section, false);
}
function wbToggleStagedDisabled(lineIdx) {
  const all = wbStagedLines();
  const me = all.find((x) => x.idx === lineIdx);
  if (!me || !me.path) return;
  const next = { ...me.attrs };
  if (next.disabled === 'yes') delete next.disabled;
  else next.disabled = 'yes';
  wbReplaceStaged(lineIdx, me.path, me.verb || 'add', next);
}
function wbFmtCount(r) {
  const p = r?.packets, b = r?.bytes;
  if (p == null && b == null) return '—';
  const np = (v) => (v == null ? '' : v >= 1e6 ? `${(v / 1e6).toFixed(1)}M` : v >= 1e3 ? `${(v / 1e3).toFixed(1)}k` : String(v));
  const nb = (v) => (v == null ? '' : v >= 1073741824 ? `${(v / 1073741824).toFixed(1)}G` : v >= 1048576 ? `${(v / 1048576).toFixed(1)}M` : v >= 1024 ? `${(v / 1024).toFixed(1)}K` : `${v}B`);
  return [p != null ? `${np(p)} pkt` : '', b != null ? nb(b) : ''].filter(Boolean).join(' · ') || '—';
}
function wbStagedControls(idx, disabled, onEdit) {
  return el('span', { class: 'wb-row-acts' },
    btn('↑', () => wbMoveStaged(idx, -1), 'sm'),
    btn('↓', () => wbMoveStaged(idx, 1), 'sm'),
    onEdit ? btn('Edit', onEdit, 'sm') : null,
    btn(disabled ? 'Ena' : 'Dis', () => wbToggleStagedDisabled(idx), 'sm'),
    btn('✕', () => wbRemoveStaged(idx), 'danger sm'));
}

/* ── From a live rule to the language ──────────────────────────────── */
// What COMMENT in rostranspiler.py refuses, taken out, so a copied comment never makes the whole draft fail to parse.
function wbCleanComment(c) {
  return String(c || '').replace(/[\x00-\x1f\x7f"'`$\\<>;&|[\]{}]/g, '').trim().slice(0, 120);
}
function wbPorts(dports) {
  return (dports || []).map((p) => (Array.isArray(p) ? p.join('-') : p)).join(',');
}
// A backend's chain as the language names it: FORWARD and DOCKER-USER are forward, prerouting is dstnat. Anything else stays as it is,
// and the modal then shows it as the live value instead of quietly picking its first option.
function wbDslChain(r, nat) {
  const c = String(r.hook || r.chain || '').toLowerCase();
  if (nat) return { prerouting: 'dstnat', dstnat: 'dstnat', postrouting: 'srcnat', srcnat: 'srcnat' }[c] || (r.action === 'dnat' ? 'dstnat' : 'srcnat');
  return { input: 'input', forward: 'forward', 'docker-user': 'forward', output: 'output' }[c] || c;
}
function wbAddrAttrs(value, plain, list) {
  const v = String(value || '');
  if (!v) return {};
  const neg = v.startsWith('!') ? '!' : '';
  const bare = v.replace(/^!/, '');
  return bare.startsWith('@') ? { [list]: neg + bare.slice(1) } : { [plain]: v };
}
// A live value the language takes one of per rule (a list of sources or interfaces) cannot be copied into one statement
function wbListValued(r) {
  return ['saddr', 'not_saddr', 'daddr', 'iif', 'not_iif', 'oif'].some((k) => String(r[k] || '').includes(','));
}
function wbFilterPreset(r) {
  const act = r.action ? (String(r.action).startsWith('jump:') ? { action: 'jump', 'jump-target': r.action.slice(5) } : { action: r.action }) : { action: 'passthrough' };
  return {
    chain: wbDslChain(r, false), ...act, protocol: r.proto || '', 'dst-port': wbPorts(r.dports),
    ...wbAddrAttrs(r.saddr || (r.not_saddr ? `!${r.not_saddr}` : ''), 'src-address', 'src-address-list'),
    ...wbAddrAttrs(r.daddr, 'dst-address', 'dst-address-list'),
    'in-interface': r.iif || (r.not_iif ? `!${r.not_iif}` : ''), 'out-interface': r.oif || '', comment: wbCleanComment(r.comment),
  };
}
function wbNatPreset(r) {
  const action = r.action === 'dnat' ? 'dst-nat' : r.to_addr ? 'src-nat' : 'masquerade';
  return {
    chain: wbDslChain(r, true), action, protocol: r.proto || '', 'dst-port': wbPorts(r.dports),
    ...wbAddrAttrs(r.saddr, 'src-address', 'src-address-list'), ...wbAddrAttrs(r.daddr, 'dst-address', 'dst-address-list'),
    'in-interface': r.iif || '', 'out-interface': r.oif || '', 'to-addresses': r.to_addr || '', 'to-ports': r.to_port ? String(r.to_port) : '', comment: wbCleanComment(r.comment),
  };
}
// The private IPv4 networks this machine has an address in, from its last reading, leaving out what Docker, libvirt and the like make.
function wbLanPrefixes(net) {
  const out = [];
  for (const i of net?.interfaces || []) {
    if (i.kind === 'loopback' || /^(docker|br-|veth|virbr|cni|flannel|podman|lxc|incus)/.test(i.name || '')) continue;
    for (const a of i.addresses || []) {
      const m = String(a.ip || '').match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
      if (!m || a.scope === 'link' || a.prefix == null) continue;
      const n = m.slice(1).map(Number);
      if (!(n[0] === 10 || (n[0] === 172 && n[1] >= 16 && n[1] < 32) || (n[0] === 192 && n[1] === 168))) continue;
      const len = Number(a.prefix);
      const mask = len === 0 ? 0 : (0xFFFFFFFF << (32 - len)) >>> 0;
      const v = ((((n[0] << 24) >>> 0) + (n[1] << 16) + (n[2] << 8) + n[3]) & mask) >>> 0;
      const cidr = `${v >>> 24}.${(v >>> 16) & 255}.${(v >>> 8) & 255}.${v & 255}/${len}`;
      if (!out.includes(cidr)) out.push(cidr);
    }
  }
  return out;
}
function wbHasCounts(rules) {
  return (rules || []).some((r) => r && (r.packets != null || r.bytes != null));
}

/* ── Flags & badges ────────────────────────────────────────────────── */
function wbFlags(...codes) {
  const map = { R: ['ok', 'Running'], A: ['ok', 'Active'], D: ['info', 'Dynamic'], S: ['pri', 'Slave'], STG: ['stg', 'Staged in Firewall draft'], U: ['warn', 'Partially modelled'], X: ['bad', 'Down / Disabled'], C: ['muted', 'Connected'] };
  return el('span', { class: 'wb-flags' }, ...codes.filter(Boolean).map((c) => {
    const [cls, tip] = map[c] || ['muted', c];
    return el('span', { class: `wb-flag wb-f-${cls}`, title: tip }, c);
  }));
}
function wbActionPill(act) {
  const a = String(act || '').toLowerCase();
  const cls = ['accept', 'allow', 'fasttrack-connection'].includes(a) ? 'ok'
    : ['drop', 'reject', 'deny'].includes(a) ? 'bad'
      : ['dst-nat', 'src-nat', 'masquerade', 'redirect'].includes(a) ? 'pri' : 'warn';
  return el('span', { class: `wb-act wb-act-${cls}` }, a || '—');
}
function wbExpPill(level) {
  const labels = { any: 'ANY', lan: 'LAN', vpn: 'VPN', blocked: 'BLOCKED', loopback: 'LOCAL', unknown: 'UNKNOWN' };
  const cls = level === 'any' ? 'bad' : level === 'lan' || level === 'unknown' ? 'warn' : level === 'vpn' ? 'pri' : 'ok';
  return el('span', { class: `wb-act wb-act-${cls}` }, labels[level] || String(level || '?').toUpperCase());
}

/* ── Data loading per target machine ───────────────────────────────── */
async function wbLoadMachine(name, force = false) {
  if (!force && WB.cache[name] && Date.now() - WB.cache[name].at < 15000) return WB.cache[name];
  const m = (WB.fleet?.machines || []).find((x) => x.name === name);
  if (!m) return { m: null, net: null, fw: null, exp: null, dev: null, traffic: [] };
  let net = null, fw = null, exp = null, dev = null, tr = [];
  const tasks = [];
  if (m.kind === 'device') {
    tasks.push(call(`/api/devices/${encodeURIComponent(name)}`).then((d) => { dev = d; net = d.network; fw = d.firewall; }).catch(() => {}));
  } else {
    tasks.push(call(`/api/network?host=${encodeURIComponent(name)}`).then((d) => { net = d.network; }).catch(() => {}));
    if (can('security.view')) {
      tasks.push(call(`/api/firewall?host=${encodeURIComponent(name)}`).then((d) => { fw = d.firewall; }).catch(() => {}));
      tasks.push(call(`/api/exposure?host=${encodeURIComponent(name)}`).then((d) => { exp = (d.hosts || []).find((h) => h.host === name) || (d.hosts || [])[0] || null; }).catch(() => {}));
    }
  }
  if (can('netscan.view')) {
    tasks.push(call(`/api/traffic?host=${encodeURIComponent(name)}`).then((d) => { tr = d.interfaces || []; }).catch(() => {}));
  }
  await Promise.all(tasks);
  const entry = { m, net, fw, exp, dev, traffic: tr, at: Date.now() };
  WB.cache[name] = entry;
  return entry;
}

/* ── Sidebar WinBox stack menu ─────────────────────────────────────── */
function wbMountMenu() {
  const nav = $('#wbnav');
  if (!nav) return;
  const groups = WB_NAV.map((g) => {
    const allowed = g.items.filter(([, , , perm]) => !perm || can(perm));
    if (!allowed.length) return null;
    return el('div', { class: 'wb-nav-grp' },
      el('span', { class: 'mg-tree-lbl' }, g.group),
      ...allowed.map(([id, label, tip]) => {
        const isStage = id === 'map' || id === 'scan';
        const active = isStage ? MG.view === id : (MG.view === 'winbox' && WB.section === id);
        return el('button', { type: 'button', 'data-wb': id, title: tip, 'aria-current': active ? 'page' : null,
          onclick: () => (isStage ? setView(id) : openWinBox(id)) }, el('span', {}, label));
      }));
  }).filter(Boolean);
  nav.replaceChildren(...groups);
}
function wbSyncNavActive() {
  document.querySelectorAll('#wbnav button').forEach((b) => {
    const id = b.dataset.wb;
    const on = (id === 'map' || id === 'scan') ? MG.view === id : (MG.view === 'winbox' && id === WB.section);
    if (on) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
}

/* ── Top WinBox Session & Safe-Mode Bar ────────────────────────────── */
function wbTopBar(fleet, data) {
  const machines = fleet.machines || [];
  const m = data.m;
  const pick = el('select', { class: 'wb-pick', 'aria-label': 'Target host or device', onchange: () => {
    MG.target = pick.value;
    WB.previewTarget = '';
    openWinBox(WB.section);
  } }, ...machines.map((x) => el('option', { value: x.name, selected: x.name === m?.name }, `${x.name} (${x.kind === 'device' ? x.label : 'Linux'} · ${x.target})`)));
  const staged = wbStagedLines();
  const safeBtn = btn(staged.length ? `Safe-Mode Draft (${staged.length})` : 'Draft (0)', () => {
    WB.drawer = WB.drawer === 'preview' ? '' : 'preview';
    openWinBox(WB.section, false);
  }, staged.length ? 'pri sm' : 'sm');
  const traceBtn = btn('What-If Trace', () => {
    WB.drawer = WB.drawer === 'whatif' ? '' : 'whatif';
    openWinBox(WB.section, false);
  }, WB.drawer === 'whatif' ? 'pri sm' : 'sm');
  // /api/dsl/stage needs plans.edit and a device report needs devices.apply: without them the button is not offered
  const mayApply = m && (m.kind === 'device' ? can('devices.apply') : can('plans.edit'));
  const applyBtn = mayApply && staged.length ? btn(m.kind === 'device' ? 'Check & Apply (Rollback)' : 'Stage in Changes', () => wbApply(m), 'pri sm') : null;
  if (applyBtn && WB.applyBusy) applyBtn.disabled = true;
  const termBtn = btn('DSL Terminal', () => { MG.target = m?.name || MG.target; setView('compose'); }, 'sm');
  const refreshBtn = m && m.kind === 'device' && can('devices.manage')
    ? btn('Read Device', async () => { await call(`/api/devices/${encodeURIComponent(m.name)}/read`, 'POST', {}); delete WB.cache[m.name]; openWinBox(WB.section, false); }, 'sm')
    : btn('Refresh', () => { if (m) delete WB.cache[m.name]; openWinBox(WB.section, false); }, 'sm');
  const discardBtn = staged.length ? btn('Discard', async () => {
    if (!(await confirmDialog({ title: 'Discard staged Firewall changes?', confirm: 'Discard', danger: true, body: `Clears all ${staged.length} staged RouterOS statements from the current draft.` }))) return;
    wbSetDraft('');
    WB.drawer = '';
    WB.applyResult = null;
    openWinBox(WB.section, false);
  }, 'danger sm') : null;

  const pendingBar = (fleet.pending || []).length ? el('div', { class: 'wb-safemode-alert' },
    el('b', {}, `Safe Mode Timer Active (${fleet.pending.length})`),
    ...fleet.pending.map((c) => el('span', { class: 'mg-row' },
      el('span', { class: 'mono small' }, `#${c.id} ${c.device} (${c.status}${c.rollback_at ? ` · reverts ${fmtClock(c.rollback_at)}` : ''})`),
      c.status === 'unconfirmed' && can('devices.apply') ? btn('Confirm & Keep', async () => {
        await call(`/api/devices/changes/${c.id}/confirm`, 'POST', {});
        openWinBox(WB.section, false);
      }, 'pri sm') : null))) : null;

  return el('div', { class: 'wb-topwrap' },
    el('div', { class: 'wb-bar' },
      el('div', { class: 'wb-bar-left' },
        el('span', { class: 'wb-lbl' }, 'Target'), pick,
        m ? el('span', { class: 'wb-dialect', title: 'Compiled native dialect for this target' }, m.target) : null,
        refreshBtn),
      el('div', { class: 'wb-bar-right' }, safeBtn, traceBtn, applyBtn, termBtn, discardBtn)),
    pendingBar);
}

/* ── Live Preview / What-If / Apply Safe-Mode Drawer ───────────────── */
function wbActionDrawer(data) {
  if (!WB.drawer) return null;
  const m = data.m;
  const staged = wbStagedLines();
  const close = btn('✕', () => { WB.drawer = ''; openWinBox(WB.section, false); }, 'sm');

  if (WB.drawer === 'preview') {
    const tgt = WB.previewTarget || m?.target || 'nftables';
    const sel = el('select', { 'aria-label': 'Compile target', onchange: () => { WB.previewTarget = sel.value; openWinBox(WB.section, false); } },
      ...TARGETS.map((t) => el('option', { value: t, selected: t === tgt }, t)));
    const pre = el('pre', {}, staged.length ? 'Compiling…' : '# No staged changes yet. Click "+ Add …" in any Firewall table to stage rules or interfaces.');
    const notes = el('div', {});
    if (staged.length) {
      call('/api/dsl/compile', 'POST', { dsl: wbDraftText(), targets: [tgt] }).then((res) => {
        const got = res.targets?.[tgt] || {};
        pre.textContent = got.text || '(nothing emitted for this target)';
        notes.replaceChildren(...(got.unsupported || []).map((u) => el('p', { class: 'warn small' }, `Line ${u.line}: ${u.why}`)),
          ...(got.notes || []).map((n) => el('p', { class: 'muted small' }, n)));
      }).catch((err) => { pre.textContent = ''; notes.replaceChildren(el('p', { class: 'bad small' }, err.message)); });
    }
    const stagedTbl = staged.length ? el('div', { class: 'wb-staged-list' }, ...staged.map((s) => el('div', { class: 'wb-staged-row' },
      wbFlags('STG'), el('code', { class: 'small' }, s.raw),
      btn('Remove', () => wbRemoveStaged(s.idx), 'danger sm')))) : null;
    return el('div', { class: 'mg-card wb-drawer' },
      el('div', { class: 'wb-drawer-hd' }, el('b', {}, `Safe-Mode Draft & Native Preview (${staged.length})`), el('div', { class: 'mg-row' }, el('span', { class: 'small muted' }, 'Target:'), sel, close)),
      stagedTbl, pre, notes);
  }

  if (WB.drawer === 'whatif') {
    const a = el('input', { placeholder: 'From IP / host (e.g. 10.42.0.50)', size: 22 });
    const b = el('input', { placeholder: 'To IP / host', value: m?.address || m?.name || '', size: 18 });
    const port = el('input', { placeholder: 'Port', value: '443', size: 6, inputmode: 'numeric' });
    const proto = el('select', {}, new Option('tcp', 'tcp'), new Option('udp', 'udp'));
    const out = el('div', {});
    const run = btn('Trace Path', async () => {
      out.replaceChildren(el('p', { class: 'muted small' }, 'Tracing path before & after staged draft…'));
      try {
        const r = await call('/api/dsl/whatif', 'POST', { host: m?.name || '', dsl: wbDraftText(), from: a.value.trim(), to: b.value.trim(), port: Number(port.value), proto: proto.value });
        const verdict = (v) => el('span', { class: v.verdict === 'allowed' ? 'ok' : v.verdict === 'blocked' ? 'bad' : 'warn' }, v.verdict);
        const hops = (v) => el('ol', { class: 'small' }, (v.hops || []).map((h) => el('li', {}, `${h.at}: ${h.what}${h.rule ? ` (${h.rule})` : ''}`)));
        out.replaceChildren(
          el('div', { class: 'mg-cols' },
            el('div', {}, el('b', {}, 'Before: '), verdict(r.before), hops(r.before)),
            el('div', {}, el('b', {}, 'After: '), verdict(r.after), hops(r.after))),
          r.changed ? el('p', { class: 'warn small' }, 'Traffic verdict changes with your staged draft.') : el('p', { class: 'muted small' }, 'Traffic verdict stays the same.'),
          ...(r.notes || []).map((n) => el('p', { class: 'warn small' }, n)));
      } catch (err) { out.replaceChildren(el('p', { class: 'bad small' }, err.message)); }
    }, 'pri sm');
    return el('div', { class: 'mg-card wb-drawer' },
      el('div', { class: 'wb-drawer-hd' }, el('b', {}, 'What-If Path Tracer (Before vs After Draft)'), close),
      el('div', { class: 'mg-row' }, a, b, port, proto, run), out);
  }

  if (WB.drawer === 'apply' && m) {
    const r = WB.applyResult && WB.applyResult.target === m.name ? WB.applyResult : null;
    const out = el('div', { class: 'stack' });
    if (!r) out.append(el('p', { class: 'muted small' }, 'Nothing has been sent for this machine yet: use the button above.'));
    else if (!r.res && !r.err) out.append(el('p', { class: 'muted small' }, m.kind === 'device' ? 'Checking the draft against the device…' : 'Staging the draft in Changes…'));
    else if (r.err) out.append(el('p', { class: 'bad small' }, r.err));
    else if (m.kind !== 'device') {
      const res = r.res;
      out.append(
        el('p', { class: res.ok ? 'ok' : 'warn' }, res.ok ? `Staged ${res.tasks} step(s) in Change Plan "Network: ${m.name}" (#${res.plan_id}).` : (res.message || 'Nothing stageable.')),
        ...(res.left || []).map((x) => el('p', { class: 'warn small' }, `Not staged: ${x}`)),
        el('div', { class: 'mg-row' },
          res.ok ? el('a', { class: 'mg-btn pri', href: `/#/topo/changes?host=${encodeURIComponent(m.name)}&plan=${res.plan_id}` }, 'Open in Changes →') : null,
          res.ok ? btn('Clear Draft', () => { wbSetDraft(''); WB.drawer = ''; WB.applyResult = null; openWinBox(WB.section, false); }, 'sm') : null));
    } else {
      const rep = r.res;
      const secs = el('input', { type: 'number', min: 60, max: 3600, value: 180, size: 6, 'aria-label': 'Rollback seconds' });
      const hold = el('input', { type: 'checkbox' });
      const st = el('p', { class: 'small muted' });
      out.append(el('pre', {}, rep.native || '(empty)'));
      if (rep.cuts_off?.cuts) out.append(el('p', { class: 'bad' }, `WARNING: blocks the controller's SSH (${rep.cuts_off.rule}). Rollback timer will revert it.`));
      out.append(...(rep.unsupported || []).map((u) => el('p', { class: 'bad small' }, `${u.statement}: ${u.why}`)));
      out.append(...(rep.notes || []).map((n) => el('p', { class: 'muted small' }, n)));
      if (rep.can_apply && can('devices.apply')) {
        out.append(el('div', { class: 'mg-row' },
          el('label', { class: 'fld' }, 'Safe-Mode Rollback (sec)', secs),
          el('label', { class: 'mg-row small' }, hold, 'Require manual confirmation'),
          btn('Apply with Rollback Timer', async () => {
            st.textContent = 'Planting rollback timer & applying…';
            try {
              const done = await call(`/api/devices/changes/${rep.id}/apply`, 'POST', { rollback: Number(secs.value), hold: hold.checked });
              follow(rep.id, st);
              st.textContent = done.message || `Applied. Auto-reverts at ${fmtClock(done.rollback_at)} unless confirmed.`;
            } catch (err) { st.className = 'small bad'; st.textContent = err.message; }
          }, rep.cuts_off?.cuts ? 'danger' : 'pri')), st);
      }
    }
    // the answer is for the draft as it was sent: one changed since is not in it
    if (r && (r.res || r.err) && r.draft !== wbDraftText()) out.append(el('p', { class: 'warn small' }, 'The draft has changed since this was sent: use the button above again to send it as it is now.'));
    return el('div', { class: 'mg-card wb-drawer' },
      el('div', { class: 'wb-drawer-hd' }, el('b', {}, m.kind === 'device' ? `Safe-Mode Check & Apply: ${m.name}` : `Stage Network Plan: ${m.name}`), close),
      out);
  }
  return null;
}

// One post per click: the drawer shows what came back, and drawing the view again (a tab, Refresh, another rule) sends nothing.
async function wbApply(m) {
  if (WB.applyBusy) return;
  const r = { target: m.name, kind: m.kind, draft: wbDraftText(), res: null, err: null };
  WB.applyBusy = true;
  WB.applyResult = r;
  WB.drawer = 'apply';
  openWinBox(WB.section, false);
  try {
    r.res = m.kind === 'device'
      ? await call(`/api/devices/${encodeURIComponent(m.name)}/report`, 'POST', { dsl: r.draft })
      : await call('/api/dsl/stage', 'POST', { host: m.name, dsl: r.draft });
  } catch (err) {
    r.err = err.message;
  } finally {
    WB.applyBusy = false;
  }
  if (WB.applyResult === r) openWinBox(WB.section, false);
}

/* ── WinBox Modal Builders ─────────────────────────────────────────── */
function wbModalForm(title, fields, onSave, previewFn) {
  const id = `wb-dlg-${Date.now()}`;
  const vals = {};
  const preview = previewFn ? el('pre', { class: 'wb-prev' }, '') : null;
  const updatePrev = () => { if (preview && previewFn) preview.textContent = previewFn(vals); };
  const controls = fields.map((f) => {
    let inp;
    if (f.options) {
      const listed = f.options.some((o) => (Array.isArray(o) ? o[0] : o) === (f.value ?? ''));
      const opts = listed || f.value == null || f.value === '' ? f.options : [...f.options, [f.value, `${f.value} (live)`]];
      inp = el('select', { 'aria-label': f.label }, ...opts.map((o) => {
        const [v, l] = Array.isArray(o) ? o : [o, o];
        return el('option', { value: v, selected: v === (f.value ?? '') }, l);
      }));
    } else {
      inp = el('input', { type: f.type || 'text', value: f.value ?? '', placeholder: f.placeholder || '', 'aria-label': f.label, required: !!f.required });
    }
    vals[f.name] = inp.value;
    inp.addEventListener('input', () => { vals[f.name] = inp.value; updatePrev(); });
    inp.addEventListener('change', () => { vals[f.name] = inp.value; updatePrev(); });
    return el('label', { class: 'sf-field' }, el('span', {}, f.label), inp);
  });
  updatePrev();
  let dlg;
  const form = el('form', { method: 'dialog', onsubmit: (ev) => {
    ev.preventDefault();
    onSave(vals);
    dlg.close();
  } },
    el('h2', { id }, title),
    el('div', { class: 'wb-form-grid' }, ...controls),
    preview,
    el('div', { class: 'sf-actions' },
      el('button', { type: 'button', class: 'sf-btn ghost', onclick: () => dlg.close() }, 'Cancel'),
      el('button', { type: 'submit', class: 'sf-btn pri' }, 'Stage in Firewall')));
  dlg = sfModal(form, id);
}

function wbModalFilterRule(preset = {}, editIdx = null) {
  const fields = [
    { name: 'chain', label: 'Chain', options: ['input', 'forward', 'output'], value: preset.chain || 'input' },
    { name: 'action', label: 'Action', options: ['accept', 'drop', 'reject', 'log', 'jump', 'passthrough', 'fasttrack-connection'], value: preset.action || 'accept' },
    { name: 'jump-target', label: 'Jump Target (jump only)', placeholder: 'chain name', value: preset['jump-target'] || '' },
    { name: 'protocol', label: 'Protocol', options: [['', '(any)'], 'tcp', 'udp', 'icmp', 'icmpv6', 'gre', 'esp'], value: preset.protocol ?? 'tcp' },
    { name: 'dst-port', label: 'Dst. Port', placeholder: '443 or 80,443 or 8000-8090', value: preset['dst-port'] || '' },
    { name: 'src-address', label: 'Src. Address / CIDR', placeholder: '10.0.0.0/8 or !192.168.1.0/24', value: preset['src-address'] || '' },
    { name: 'dst-address', label: 'Dst. Address / CIDR', placeholder: 'optional', value: preset['dst-address'] || '' },
    { name: 'in-interface', label: 'In. Interface', placeholder: 'eth0 / ether1', value: preset['in-interface'] || '' },
    { name: 'out-interface', label: 'Out. Interface', placeholder: 'optional', value: preset['out-interface'] || '' },
    { name: 'connection-state', label: 'Connection State', placeholder: 'established,related', value: preset['connection-state'] || '' },
    { name: 'src-address-list', label: 'Src. Address List', placeholder: 'optional list name', value: preset['src-address-list'] || '' },
    { name: 'dst-address-list', label: 'Dst. Address List', placeholder: 'optional list name', value: preset['dst-address-list'] || '' },
    { name: 'place-before', label: 'Place Before (index)', placeholder: '0 (top) or blank (append)', value: preset['place-before'] || '' },
    { name: 'disabled', label: 'Disabled', options: [['', 'no (enabled)'], ['yes', 'yes (disabled)']], value: preset.disabled || '' },
    { name: 'comment', label: 'Comment', placeholder: 'Allow HTTPS from LAN', value: preset.comment || '' },
  ];
  wbModalForm(editIdx != null ? 'Edit Firewall Filter Rule' : 'New Firewall Filter Rule', fields,
    (v) => (editIdx != null ? wbReplaceStaged(editIdx, 'ip firewall filter', 'add', v) : wbAppendStmt('ip firewall filter', 'add', v)),
    (v) => wbFormatStmt('ip firewall filter', 'add', v));
}

function wbModalNatRule(preset = {}, editIdx = null) {
  const fields = [
    { name: 'chain', label: 'Chain', options: ['dstnat', 'srcnat'], value: preset.chain || 'dstnat' },
    { name: 'action', label: 'Action', options: ['dst-nat', 'masquerade', 'src-nat', 'redirect'], value: preset.action || 'dst-nat' },
    { name: 'protocol', label: 'Protocol', options: [['', '(any)'], 'tcp', 'udp'], value: preset.protocol ?? 'tcp' },
    { name: 'in-interface', label: 'In. Interface (WAN)', placeholder: 'ether1', value: preset['in-interface'] || '' },
    { name: 'out-interface', label: 'Out. Interface', placeholder: 'optional', value: preset['out-interface'] || '' },
    { name: 'dst-port', label: 'Outside Dst. Port', placeholder: '443', value: preset['dst-port'] || '' },
    { name: 'to-addresses', label: 'To Address', placeholder: '10.42.0.20', value: preset['to-addresses'] || '' },
    { name: 'to-ports', label: 'To Port', placeholder: '443', value: preset['to-ports'] || '' },
    { name: 'src-address', label: 'Src. Address', placeholder: 'optional', value: preset['src-address'] || '' },
    { name: 'dst-address', label: 'Dst. Address', placeholder: 'optional (the outside address)', value: preset['dst-address'] || '' },
    { name: 'src-address-list', label: 'Src. Address List', placeholder: 'optional list name', value: preset['src-address-list'] || '' },
    { name: 'dst-address-list', label: 'Dst. Address List', placeholder: 'optional list name', value: preset['dst-address-list'] || '' },
    { name: 'disabled', label: 'Disabled', options: [['', 'no (enabled)'], ['yes', 'yes (disabled)']], value: preset.disabled || '' },
    { name: 'comment', label: 'Comment', placeholder: 'Reverse proxy HTTPS', value: preset.comment || '' },
  ];
  wbModalForm(editIdx != null ? 'Edit Firewall NAT Rule' : 'New Firewall NAT Rule', fields,
    (v) => (editIdx != null ? wbReplaceStaged(editIdx, 'ip firewall nat', 'add', v) : wbAppendStmt('ip firewall nat', 'add', v)),
    (v) => wbFormatStmt('ip firewall nat', 'add', v));
}

function wbModalAddrList() {
  const fields = [
    { name: 'list', label: 'List Name', required: true, placeholder: 'mgmt-lan' },
    { name: 'address', label: 'Address / CIDR / Range', required: true, placeholder: '10.42.0.0/24' },
    { name: 'comment', label: 'Comment', placeholder: 'Office LAN' },
  ];
  wbModalForm('New Address List Entry', fields, (v) => wbAppendStmt('ip firewall address-list', 'add', v), (v) => wbFormatStmt('ip firewall address-list', 'add', v));
}

/* ── Section 1: IP → Firewall (WebFig 4-tab window) ────────────────── */
function wbRenderFirewall(data) {
  const fw = data.fw || {};
  const exp = data.exp;
  const staged = wbStagedLines();
  const sub = WB.sub.firewall || 'filter';
  const rules = fw.rules || [];
  const nat = fw.nat || [];
  const stgFilter = staged.filter((s) => s.path === 'ip firewall filter');
  const stgNat = staged.filter((s) => s.path === 'ip firewall nat');
  const stgList = staged.filter((s) => s.path === 'ip firewall address-list');
  const expItems = exp?.items || [];

  const tabs = [
    ['filter', `Filter Rules (${rules.length + stgFilter.length})`],
    ['nat', `NAT (${nat.length + stgNat.length})`],
    ['addrlist', `Address Lists (${stgList.length})`],
    ['exposure', `Connections / Exposure (${expItems.length})`],
  ];
  const tabBar = el('div', { class: 'wb-tabs', role: 'tablist' }, ...tabs.map(([id, lbl]) => el('button', {
    type: 'button', role: 'tab', 'aria-selected': String(sub === id), class: sub === id ? 'on' : '',
    onclick: () => { WB.sub.firewall = id; openWinBox('firewall', false); },
  }, lbl)));

  const pol = Object.entries(fw.policies || {}).map(([k, v]) => el('span', { class: 'wb-pol' }, el('span', { class: 'muted' }, `${k}: `), wbActionPill(v)));
  const polBar = el('div', { class: 'wb-polbar' },
    el('span', { class: 'small muted' }, `Backends: ${(fw.backends || []).join(', ') || (fw.readable === false ? 'unreadable' : 'none')}`),
    ...pol);

  let body;
  if (sub === 'filter') {
    const tblHost = el('div', {});
    const chainSel = el('select', { 'aria-label': 'Filter by chain', onchange: () => { WB.fwChain = chainSel.value; drawRules(); } },
      new Option('All chains', ''), new Option('input', 'input'), new Option('forward', 'forward'), new Option('output', 'output'));
    chainSel.value = WB.fwChain;
    const actSel = el('select', { 'aria-label': 'Filter by action', onchange: () => { WB.fwAction = actSel.value; drawRules(); } },
      new Option('All actions', ''), new Option('accept', 'accept'), new Option('drop', 'drop'), new Option('reject', 'reject'), new Option('jump', 'jump'), new Option('log', 'log'));
    actSel.value = WB.fwAction;
    const qIn = el('input', { type: 'search', value: WB.find, placeholder: 'Filter port, IP, interface, comment…', 'aria-label': 'Filter firewall rules', oninput: () => { WB.find = qIn.value; drawRules(); } });
    const lans = wbLanPrefixes(data.net);
    const presets = el('select', { 'aria-label': 'Quick rule preset', onchange: () => {
      const p = presets.value; presets.value = '';
      if (p === 'ssh') lans.forEach((lan) => wbAppendStmt('ip firewall filter', 'add', { chain: 'input', 'src-address': lan, protocol: 'tcp', 'dst-port': '22', action: 'accept', comment: 'Admin SSH from LAN' }));
      else if (p === 'https') wbAppendStmt('ip firewall filter', 'add', { chain: 'input', protocol: 'tcp', 'dst-port': '443', action: 'accept', comment: 'HTTPS' });
      else if (p === 'wg') wbAppendStmt('ip firewall filter', 'add', { chain: 'input', protocol: 'udp', 'dst-port': '51820', action: 'accept', comment: 'WireGuard VPN' });
      else if (p === 'smb') wbAppendStmt('ip firewall filter', 'add', { chain: 'input', protocol: 'tcp', 'dst-port': '445', action: 'drop', comment: 'Drop SMB' });
    } }, new Option('+ Quick Preset…', ''), ...(lans.length ? [new Option(`Allow SSH (22/tcp) from ${lans.join(', ')}`, 'ssh')] : []), new Option('Allow HTTPS (443/tcp)', 'https'), new Option('Allow WireGuard (51820/udp)', 'wg'), new Option('Drop SMB (445/tcp)', 'smb'));

    const baseRows = [
      ...stgFilter.map((s, i) => ({ staged: true, idx: s.idx, num: `S${i + 1}`, disabled: s.attrs.disabled === 'yes', flags: s.attrs.disabled === 'yes' ? ['STG', 'X'] : ['STG'], chain: s.attrs.chain || '', action: s.attrs.action || '', proto: s.attrs.protocol || '', saddr: s.attrs['src-address'] || s.attrs['src-address-list'] || '', daddr: s.attrs['dst-address'] || s.attrs['dst-address-list'] || '', dport: s.attrs['dst-port'] || '', iif: s.attrs['in-interface'] || '', oif: s.attrs['out-interface'] || '', hits: '—', comment: s.attrs.comment || '', raw: s.attrs })),
      ...rules.map((r, i) => ({ staged: false, live: r, liveIdx: i, num: String(i), disabled: !!r.disabled, flags: [r.disabled ? 'X' : 'A', (r.unmodelled || []).length ? 'U' : ''].filter(Boolean), chain: r.chain || '', action: r.action || '', proto: r.proto || '', saddr: r.saddr || (r.not_saddr ? `!${r.not_saddr}` : ''), daddr: r.daddr || '', dport: wbPorts(r.dports), iif: r.iif || '', oif: r.oif || '', hits: wbFmtCount(r), comment: r.comment || '' })),
    ];
    // the counters a backend reads (nft counter, RouterOS bytes and packets): with none, there is no Hits column at all
    const hits = wbHasCounts(rules);
    function drawRules() {
      const q = WB.find.trim().toLowerCase();
      const filtered = baseRows.filter((r) => {
        if (WB.fwChain && r.chain !== WB.fwChain) return false;
        if (WB.fwAction && r.action !== WB.fwAction) return false;
        return !q || `${r.chain} ${r.action} ${r.proto} ${r.saddr} ${r.daddr} ${r.dport} ${r.iif} ${r.oif} ${r.comment}`.toLowerCase().includes(q);
      });
      const liveActs = (r) => {
        if (wbListValued(r.live)) return el('span', { class: 'small muted', title: 'This rule matches a list of addresses or interfaces; the language takes one per rule' }, 'list');
        const acts = [btn('Clone', () => wbModalFilterRule(wbFilterPreset(r.live)), 'sm')];
        // an override is the opposite verdict at the top of the same chain: only an accept, a drop or a reject has one
        if (['accept', 'drop', 'reject'].includes(r.live.action)) {
          acts.push(btn('Override', () => wbModalFilterRule({ ...wbFilterPreset(r.live), action: r.live.action === 'accept' ? 'drop' : 'accept', 'place-before': '0',
            comment: wbCleanComment(`Override #${r.liveIdx}: ${r.comment || r.dport || r.chain}`) }), 'sm'));
        }
        return el('span', { class: 'wb-row-acts' }, ...acts);
      };
      tblHost.replaceChildren(filtered.length ? table(
        ['#', 'Flags', 'Chain', 'Action', 'Proto', 'Src. Address', 'Dst. Address', 'Dst. Port', 'In. Iface', 'Out. Iface', ...(hits ? ['Hits'] : []), 'Comment', ''],
        filtered.map((r) => [
          el('span', { class: 'mono muted' }, r.num), wbFlags(...r.flags), el('span', { class: 'mono' }, r.chain), wbActionPill(r.action),
          el('span', { class: 'mono' }, r.proto || 'any'), el('span', { class: 'mono' }, r.saddr), el('span', { class: 'mono' }, r.daddr),
          el('span', { class: 'mono' }, r.dport), el('span', { class: 'mono' }, r.iif), el('span', { class: 'mono' }, r.oif),
          ...(hits ? [el('span', { class: 'mono small muted' }, r.hits)] : []), r.comment,
          r.staged ? wbStagedControls(r.idx, r.disabled, () => wbModalFilterRule(r.raw, r.idx)) : liveActs(r),
        ])) : el('p', { class: 'muted small' }, fw.readable === false ? 'Firewall rules have not been read yet (requires deploy access / Measure now). You can still click "+ Add Rule" to stage rules.' : 'No firewall filter rules match.'));
    }
    drawRules();
    const toolbar = el('div', { class: 'wb-toolbar' },
      btn('+ Add Rule', () => wbModalFilterRule(), 'pri sm'), presets, chainSel, actSel, qIn);
    body = el('div', { class: 'wb-pane' }, toolbar, tblHost);
  } else if (sub === 'nat') {
    const fwds = (WB.fleet?.forwards || []).filter((x) => x.device === data.m?.name);
    const hits = wbHasCounts(nat);
    const hitCell = (txt) => (hits ? [el('span', { class: 'mono small muted' }, txt)] : []);
    const rows = [
      ...stgNat.map((s, i) => [el('span', { class: 'mono muted' }, `S${i + 1}`), wbFlags(...(s.attrs.disabled === 'yes' ? ['STG', 'X'] : ['STG'])), el('span', { class: 'mono' }, s.attrs.chain || ''), wbActionPill(s.attrs.action || ''), el('span', { class: 'mono' }, s.attrs.protocol || ''), el('span', { class: 'mono' }, s.attrs['in-interface'] || s.attrs['out-interface'] || ''), el('span', { class: 'mono' }, s.attrs['dst-port'] || ''), el('span', { class: 'mono' }, `${s.attrs['to-addresses'] || ''}${s.attrs['to-ports'] ? ':' + s.attrs['to-ports'] : ''}`), ...hitCell('—'), s.attrs.comment || '', wbStagedControls(s.idx, s.attrs.disabled === 'yes', () => wbModalNatRule(s.attrs, s.idx))]),
      ...nat.map((r, i) => [el('span', { class: 'mono muted' }, String(i)), wbFlags(r.disabled ? 'X' : 'A'), el('span', { class: 'mono' }, r.chain || ''), wbActionPill(r.action || ''), el('span', { class: 'mono' }, r.proto || ''), el('span', { class: 'mono' }, r.iif || r.oif || ''), el('span', { class: 'mono' }, wbPorts(r.dports)), el('span', { class: 'mono' }, `${r.to_addr || ''}${r.to_port ? ':' + r.to_port : ''}`), ...hitCell(wbFmtCount(r)), r.comment || '',
        wbListValued(r) ? el('span', { class: 'small muted', title: 'This rule matches a list of addresses or interfaces; the language takes one per rule' }, 'list') : btn('Clone', () => wbModalNatRule(wbNatPreset(r)), 'sm')]),
      ...fwds.map((x, i) => [el('span', { class: 'mono muted' }, `F${i}`), wbFlags('D'), el('span', { class: 'mono' }, 'dstnat'), wbActionPill('dst-nat'), el('span', { class: 'mono' }, x.proto), el('span', { class: 'mono' }, x.from_wan ? 'WAN' : ''), el('span', { class: 'mono' }, String(x.outside_port)), el('span', { class: 'mono' }, `${x.to_addr}:${x.to_port}`), ...hitCell('—'), x.nat_rule || '', '']),
    ];
    body = el('div', { class: 'wb-pane' },
      el('div', { class: 'wb-toolbar' }, btn('+ Add NAT Rule', () => wbModalNatRule(), 'pri sm'), btn('+ Masquerade WAN', () => wbModalNatRule({ chain: 'srcnat', action: 'masquerade', 'out-interface': 'eth0', comment: 'NAT Masquerade' }), 'sm')),
      rows.length ? table(['#', 'Flags', 'Chain', 'Action', 'Proto', 'Interface', 'Dst. Port', 'To Address:Port', ...(hits ? ['Hits'] : []), 'Comment', ''], rows)
        : el('p', { class: 'muted small' }, 'No NAT or port-forward rules on this machine yet.'));
  } else if (sub === 'addrlist') {
    body = el('div', { class: 'wb-pane' },
      el('div', { class: 'wb-toolbar' }, btn('+ Add List Entry', () => wbModalAddrList(), 'pri sm')),
      stgList.length ? table(['Flags', 'List', 'Address / CIDR', 'Comment', ''], stgList.map((s) => [wbFlags('STG'), el('span', { class: 'mono' }, s.attrs.list || ''), el('span', { class: 'mono' }, s.attrs.address || ''), s.attrs.comment || '', btn('✕', () => wbRemoveStaged(s.idx), 'danger sm')]))
        : el('p', { class: 'muted small' }, 'No address-list entries staged yet. Address lists compile to nftables sets, RouterOS address-lists, and pfSense aliases.'));
  } else {
    const items = expItems;
    const tunnels = exp?.tunnels || [];
    const lans = wbLanPrefixes(data.net);
    // A published container port is reached through FORWARD after Docker's DNAT, so only a forward rule stops it (fw-rule writes it in
    // DOCKER-USER). LAN Only is an accept from each LAN this machine is on, then a drop for everyone else, in that order.
    const chainOf = (i) => (i.kind === 'published' ? 'forward' : 'input');
    const lanOnly = (i) => {
      for (const lan of lans) wbAppendStmt('ip firewall filter', 'add', { chain: chainOf(i), protocol: i.proto, 'dst-port': String(i.port), 'src-address': lan, action: 'accept', comment: `LAN ${i.port}/${i.proto}` });
      wbAppendStmt('ip firewall filter', 'add', { chain: chainOf(i), protocol: i.proto, 'dst-port': String(i.port), action: 'drop', comment: `Only LAN ${i.port}/${i.proto}` });
    };
    body = el('div', { class: 'wb-pane' },
      items.length ? table(['Exposure', 'Port / Proto', 'Bound', 'Service / Container', 'Reason', 'Quick Firewall'], items.map((i) => [
        wbExpPill(i.level), el('span', { class: 'mono' }, `${i.port}/${i.proto}`), el('span', { class: 'mono' }, i.addr || '*'),
        i.kind === 'published' ? `container ${i.container}` : (i.process || []).join(', '),
        [i.rule, ...(i.why || [])].filter(Boolean).join('; '),
        el('span', { class: 'mg-row' },
          btn('Drop', () => wbAppendStmt('ip firewall filter', 'add', { chain: chainOf(i), protocol: i.proto, 'dst-port': String(i.port), action: 'drop', comment: `Block ${i.port}/${i.proto}` }), 'danger sm'),
          lans.length ? btn(`Only ${lans.join(', ')}`, () => lanOnly(i), 'sm') : el('span', { class: 'small muted', title: 'No private network address was read on this machine' }, 'no LAN read')),
      ])) : el('p', { class: 'muted small' }, 'No listener exposure data for this target.'),
      tunnels.length ? el('div', { style: 'margin-top:12px' }, el('h3', { class: 'wb-h3' }, 'Outbound Tunnels'), table(['Exposure', 'Public', 'Local', 'Through'], tunnels.map((t) => [wbExpPill(t.level), t.public || '?', t.local || '', t.label || '']))) : null);
  }

  return el('div', { class: 'mg-card wb-win' }, polBar, tabBar, body);
}

/* ── Section 2: Interfaces (Interface / Bridge / VLAN / Bonding / WG) ─ */
function wbRenderInterfaces(data) {
  const net = data.net || {};
  const ifaces = (net.interfaces || []).filter((i) => i.kind !== 'loopback');
  const trByName = new Map((data.traffic || []).map((x) => [x.iface, x]));
  const staged = wbStagedLines();
  const sub = WB.sub.interfaces || 'iface';
  const bridges = ifaces.filter((i) => i.kind === 'bridge');
  const vlans = ifaces.filter((i) => i.kind === 'vlan' || i.vlan_id);
  const bonds = ifaces.filter((i) => i.kind === 'bond');
  const wgs = ifaces.filter((i) => i.kind === 'wireguard');
  const stgBridge = staged.filter((s) => s.path === 'interface bridge' || s.path === 'interface bridge port');
  const stgVlan = staged.filter((s) => s.path === 'interface vlan');
  const stgBond = staged.filter((s) => s.path === 'interface bonding');
  const stgWg = staged.filter((s) => s.path === 'interface wireguard' || s.path === 'interface wireguard peers');

  const tabs = [
    ['iface', `Interface (${ifaces.length})`],
    ['bridge', `Bridge (${bridges.length + stgBridge.length})`],
    ['vlan', `VLAN (${vlans.length + stgVlan.length})`],
    ['bonding', `Bonding (${bonds.length + stgBond.length})`],
    ['wireguard', `WireGuard (${wgs.length + stgWg.length})`],
  ];
  const tabBar = el('div', { class: 'wb-tabs', role: 'tablist' }, ...tabs.map(([id, lbl]) => el('button', {
    type: 'button', role: 'tab', 'aria-selected': String(sub === id), class: sub === id ? 'on' : '',
    onclick: () => { WB.sub.interfaces = id; openWinBox('interfaces', false); },
  }, lbl)));

  let body;
  if (sub === 'iface') {
    const tblHost = el('div', {});
    const qIn = el('input', { type: 'search', value: WB.find, placeholder: 'Filter interface, IP, MAC, master…', 'aria-label': 'Filter interfaces', oninput: () => { WB.find = qIn.value; drawIfaces(); } });
    function drawIfaces() {
      const q = WB.find.trim().toLowerCase();
      const rows = ifaces.filter((i) => !q || `${i.name} ${i.kind} ${i.mac || ''} ${i.master || ''} ${(i.addresses || []).map((a) => a.ip).join(' ')}`.toLowerCase().includes(q));
      tblHost.replaceChildren(rows.length ? table(['Flags', 'Name', 'Type', 'MTU', 'Master', 'Addresses', 'MAC', 'RX / TX (last read)'], rows.map((i) => {
        const up = String(i.state).toLowerCase() === 'up';
        const tr = trByName.get(i.name);
        const addrs = (i.addresses || []).filter((a) => a.scope !== 'link').map((a) => `${a.ip}/${a.prefix}`).join(', ');
        return [
          wbFlags(up ? 'R' : 'X', i.master ? 'S' : ''),
          el('span', { class: 'mono' }, i.name),
          `${i.kind || 'ether'}${i.vlan_id ? ` (id ${i.vlan_id})` : ''}`,
          el('span', { class: 'mono' }, String(i.mtu || '')),
          el('span', { class: 'mono muted' }, i.master || ''),
          el('span', { class: 'mono' }, addrs || '—'),
          el('span', { class: 'mono muted small' }, i.mac || ''),
          // rates between the last readings (a scan or a device read, with traffic monitoring on), not a live feed
          tr ? el('span', { class: 'wb-traffic-cell', title: `Read at ${tr.latest?.at ? fmtClock(tr.latest.at) : 'no reading'}; updated when the machine is read again` },
            el('span', { class: 'mono small' }, `${rate(tr.latest?.rx_rate) || '0'} / ${rate(tr.latest?.tx_rate) || '0'}`),
            typeof spark === 'function' && (tr.series || []).length > 1 ? el('span', { class: 'wb-sparks' }, spark(tr.series, 'rx_rate'), spark(tr.series, 'tx_rate')) : null,
            tr.latest?.at ? el('span', { class: 'small muted' }, `at ${fmtClock(tr.latest.at)}`) : null) : '—',
        ];
      })) : el('p', { class: 'muted small' }, 'No interfaces read for this target yet.'));
    }
    drawIfaces();
    body = el('div', { class: 'wb-pane' },
      el('div', { class: 'wb-toolbar' }, qIn,
        btn('+ Bridge', () => wbModalBridge(), 'sm'),
        btn('+ VLAN', () => wbModalVlan(ifaces), 'sm'),
        btn('+ Bond', () => wbModalBond(ifaces), 'sm')),
      tblHost);
  } else if (sub === 'bridge') {
    const rows = [
      ...stgBridge.map((s) => [wbFlags('STG'), el('span', { class: 'mono' }, s.attrs.name || s.attrs.bridge || ''), s.path === 'interface bridge port' ? `port ${s.attrs.interface} (pvid ${s.attrs.pvid || 1})` : `vlan-filtering=${s.attrs['vlan-filtering'] || 'no'}`, el('span', { class: 'mono' }, s.attrs.mtu || ''), btn('✕', () => wbRemoveStaged(s.idx), 'danger sm')]),
      ...bridges.map((b) => {
        const members = ifaces.filter((x) => x.master === b.name).map((x) => x.name).join(', ');
        return [wbFlags(String(b.state).toLowerCase() === 'up' ? 'R' : 'X'), el('span', { class: 'mono' }, b.name), members ? `ports: ${members}` : 'no ports', el('span', { class: 'mono' }, String(b.mtu || '')), ''];
      }),
    ];
    body = el('div', { class: 'wb-pane' },
      el('div', { class: 'wb-toolbar' }, btn('+ Add Bridge', () => wbModalBridge(), 'pri sm'), btn('+ Add Bridge Port', () => wbModalBridgePort(bridges, ifaces), 'sm')),
      rows.length ? table(['Flags', 'Bridge', 'Ports / Detail', 'MTU', ''], rows) : el('p', { class: 'muted small' }, 'No bridges on this machine.'));
  } else if (sub === 'vlan') {
    const rows = [
      ...stgVlan.map((s) => [wbFlags('STG'), el('span', { class: 'mono' }, s.attrs.name || ''), el('span', { class: 'mono' }, s.attrs['vlan-id'] || ''), el('span', { class: 'mono' }, s.attrs.interface || ''), el('span', { class: 'mono' }, s.attrs.mtu || ''), btn('✕', () => wbRemoveStaged(s.idx), 'danger sm')]),
      ...vlans.map((v) => [wbFlags(String(v.state).toLowerCase() === 'up' ? 'R' : 'X'), el('span', { class: 'mono' }, v.name), el('span', { class: 'mono' }, String(v.vlan_id || '')), el('span', { class: 'mono' }, v.master || ''), el('span', { class: 'mono' }, String(v.mtu || '')), '']),
    ];
    body = el('div', { class: 'wb-pane' },
      el('div', { class: 'wb-toolbar' }, btn('+ Add VLAN', () => wbModalVlan(ifaces), 'pri sm')),
      rows.length ? table(['Flags', 'Name', 'VLAN ID', 'Parent Interface', 'MTU', ''], rows) : el('p', { class: 'muted small' }, 'No VLAN interfaces on this machine.'));
  } else if (sub === 'bonding') {
    const rows = [
      ...stgBond.map((s) => [wbFlags('STG'), el('span', { class: 'mono' }, s.attrs.name || ''), s.attrs.mode || 'active-backup', el('span', { class: 'mono' }, s.attrs.slaves || ''), el('span', { class: 'mono' }, s.attrs.mtu || ''), btn('✕', () => wbRemoveStaged(s.idx), 'danger sm')]),
      ...bonds.map((b) => {
        const slaves = ifaces.filter((x) => x.master === b.name).map((x) => x.name).join(', ');
        return [wbFlags(String(b.state).toLowerCase() === 'up' ? 'R' : 'X'), el('span', { class: 'mono' }, b.name), b.mode || 'bond', el('span', { class: 'mono' }, slaves), el('span', { class: 'mono' }, String(b.mtu || '')), ''];
      }),
    ];
    body = el('div', { class: 'wb-pane' },
      el('div', { class: 'wb-toolbar' }, btn('+ Add Bond', () => wbModalBond(ifaces), 'pri sm')),
      rows.length ? table(['Flags', 'Name', 'Mode', 'Slaves', 'MTU', ''], rows) : el('p', { class: 'muted small' }, 'No bonding interfaces on this machine.'));
  } else {
    const rows = [
      ...stgWg.map((s) => [wbFlags('STG'), s.path.endsWith('peers') ? 'Peer' : 'Interface', el('span', { class: 'mono' }, s.attrs.name || s.attrs.interface || ''), el('span', { class: 'mono small' }, s.attrs['public-key'] || `port ${s.attrs['listen-port'] || ''}`), el('span', { class: 'mono small' }, s.attrs['allowed-address'] || ''), btn('✕', () => wbRemoveStaged(s.idx), 'danger sm')]),
      ...wgs.map((w) => [wbFlags(String(w.state).toLowerCase() === 'up' ? 'R' : 'X'), 'Interface', el('span', { class: 'mono' }, w.name), el('span', { class: 'mono small' }, (w.addresses || []).map((a) => `${a.ip}/${a.prefix}`).join(', ')), el('span', { class: 'mono small' }, `mtu ${w.mtu || ''}`), '']),
    ];
    body = el('div', { class: 'wb-pane' },
      el('div', { class: 'wb-toolbar' }, btn('+ Add WG Interface', () => wbModalWgIface(), 'pri sm'), btn('+ Add WG Peer', () => wbModalWgPeer(wgs, data.m), 'sm')),
      rows.length ? table(['Flags', 'Kind', 'Interface', 'Address / Key', 'Allowed / Detail', ''], rows) : el('p', { class: 'muted small' }, 'No WireGuard interfaces or peers on this machine.'));
  }
  return el('div', { class: 'mg-card wb-win' }, tabBar, body);
}

function wbModalBridge() {
  wbModalForm('New Bridge Interface', [
    { name: 'name', label: 'Bridge Name', required: true, placeholder: 'br0' },
    { name: 'vlan-filtering', label: 'VLAN Filtering', options: ['no', 'yes'], value: 'no' },
    { name: 'mtu', label: 'MTU', placeholder: '1500' },
    { name: 'comment', label: 'Comment', placeholder: 'LAN Bridge' },
  ], (v) => wbAppendStmt('interface bridge', 'add', v), (v) => wbFormatStmt('interface bridge', 'add', v));
}
function wbModalBridgePort(bridges, ifaces) {
  wbModalForm('Add Bridge Port', [
    { name: 'bridge', label: 'Bridge', required: true, placeholder: bridges[0]?.name || 'br0', value: bridges[0]?.name || '' },
    { name: 'interface', label: 'Member Interface', required: true, placeholder: ifaces[0]?.name || 'eth1' },
    { name: 'pvid', label: 'PVID (VLAN)', placeholder: '1', value: '1' },
  ], (v) => wbAppendStmt('interface bridge port', 'add', v), (v) => wbFormatStmt('interface bridge port', 'add', v));
}
function wbModalVlan(ifaces) {
  wbModalForm('New VLAN Interface', [
    { name: 'name', label: 'VLAN Interface Name', required: true, placeholder: 'vlan20' },
    { name: 'vlan-id', label: 'VLAN ID (1–4094)', required: true, placeholder: '20' },
    { name: 'interface', label: 'Parent Interface', required: true, placeholder: ifaces[0]?.name || 'eth0', value: ifaces[0]?.name || '' },
    { name: 'mtu', label: 'MTU', placeholder: '1500' },
    { name: 'comment', label: 'Comment', placeholder: 'Storage VLAN' },
  ], (v) => wbAppendStmt('interface vlan', 'add', v), (v) => wbFormatStmt('interface vlan', 'add', v));
}
function wbModalBond(ifaces) {
  wbModalForm('New Bonding Interface', [
    { name: 'name', label: 'Bond Name', required: true, placeholder: 'bond0' },
    { name: 'slaves', label: 'Slave Interfaces (comma-separated)', required: true, placeholder: ifaces.slice(0, 2).map((x) => x.name).join(',') || 'eth0,eth1' },
    { name: 'mode', label: 'Mode', options: ['802.3ad', 'active-backup', 'balance-rr', 'balance-xor', 'balance-tlb', 'balance-alb'], value: '802.3ad' },
    { name: 'mtu', label: 'MTU', placeholder: '9000' },
  ], (v) => wbAppendStmt('interface bonding', 'add', v), (v) => wbFormatStmt('interface bonding', 'add', v));
}
function wbModalWgIface() {
  wbModalForm('New WireGuard Interface', [
    { name: 'name', label: 'Interface Name', required: true, placeholder: 'wg0' },
    { name: 'listen-port', label: 'Listen Port (UDP)', placeholder: '51820', value: '51820' },
    { name: 'mtu', label: 'MTU', placeholder: '1420', value: '1420' },
  ], (v) => wbAppendStmt('interface wireguard', 'add', v), (v) => wbFormatStmt('interface wireguard', 'add', v));
}
// The preshared key is made in the vault when the peer is staged (POST /api/dsl/wg-psk) and the draft names it, preshared-key=vault:<name>:
// the key is shown here once, for the peer device, and is put in only when the change is applied. none is a choice, never a silence.
function wbModalWgPeer(wgs, m) {
  wbModalForm('New WireGuard Peer', [
    { name: 'interface', label: 'WireGuard Interface', required: true, placeholder: wgs[0]?.name || 'wg0', value: wgs[0]?.name || 'wg0' },
    { name: 'public-key', label: 'Peer Public Key', required: true, placeholder: 'base64 44-char key=' },
    { name: 'allowed-address', label: 'Allowed CIDRs', required: true, placeholder: '10.8.0.2/32' },
    { name: 'endpoint-address', label: 'Endpoint (host:port)', placeholder: 'vpn.example:51820' },
    { name: 'persistent-keepalive', label: 'Keepalive (sec)', placeholder: '25' },
    { name: 'comment', label: 'Comment', placeholder: 'Peer name' },
    { name: 'psk', label: 'Preshared key', options: [['generate', 'generate (the default): made in the vault, shown once'], ['none', 'none: the handshake is X25519 alone']], value: 'generate' },
  ], (v) => wbStageWgPeer(v, m), (v) => {
    const { psk, ...attrs } = v;
    const line = wbFormatStmt('interface wireguard peers', 'add', psk === 'none' ? attrs : { ...attrs, 'preshared-key': 'vault:<made when staged>' });
    return psk === 'none' ? `${line}\n# no preshared key: a recording of this tunnel can be opened once X25519 is broken` : line;
  });
}
async function wbStageWgPeer(v, m) {
  const { psk, ...attrs } = v;
  if (psk === 'none') {
    wbAppendStmt('interface wireguard peers', 'add', attrs);
    notify('This peer has no preshared key: its handshake is X25519 alone, and the plan says so.', 'warn');
    return;
  }
  let got;
  try {
    got = await call('/api/dsl/wg-psk', 'POST', { machine: m?.name || '', iface: attrs.interface, pubkey: attrs['public-key'] });
  } catch (err) {
    await noticeDialog({ title: 'No preshared key was made', body: `${err.message}\n\nNothing was staged. Choose none to stage the peer without one, or try again once the vault is open.` });
    return;
  }
  wbAppendStmt('interface wireguard peers', 'add', { ...attrs, 'preshared-key': got.ref });
  const box = el('div', { class: 'stack' },
    el('p', {}, 'Put this line in the [Peer] section of the peer device\'s configuration:'),
    el('pre', { class: 'mono' }, got.line),
    el('p', { class: 'muted small' }, `The controller keeps it in the vault as ${got.name}, puts it on ${m?.name || 'this machine'} only when the change is applied, and does not show it again.`));
  got = null;
  const id = `wb-psk-${Date.now()}`;
  let dlg;
  const form = el('form', { method: 'dialog', onsubmit: (ev) => { ev.preventDefault(); dlg.close(); } },
    el('h2', { id }, 'The preshared key, once'), box,
    el('div', { class: 'sf-actions' }, el('button', { type: 'submit', class: 'sf-btn pri' }, 'I have copied it')));
  dlg = sfModal(form, id);
  dlg.addEventListener('close', () => box.replaceChildren());
}

/* ── Section 3: IP → Addresses ─────────────────────────────────────── */
function wbRenderAddresses(data) {
  const ifaces = data.net?.interfaces || [];
  const staged = wbStagedLines().filter((s) => s.path === 'ip address' || s.path === 'ipv6 address');
  const rows = [
    ...staged.map((s) => [wbFlags('STG'), el('span', { class: 'mono' }, s.attrs.address || ''), el('span', { class: 'mono' }, s.attrs.interface || ''), s.path.startsWith('ipv6') ? 'IPv6' : 'IPv4', 'staged', s.attrs.comment || '', btn('✕', () => wbRemoveStaged(s.idx), 'danger sm')]),
    ...ifaces.flatMap((i) => (i.addresses || []).filter((a) => a.scope !== 'link').map((a) => [
      wbFlags('A', a.dynamic ? 'D' : ''), el('span', { class: 'mono' }, `${a.ip}/${a.prefix}`), el('span', { class: 'mono' }, i.name),
      String(a.ip).includes(':') ? 'IPv6' : 'IPv4', a.scope || 'global', '', '',
    ])),
  ];
  const addAddr = () => wbModalForm('Add IP Address', [
    { name: 'address', label: 'Address / Prefix', required: true, placeholder: '10.42.0.10/24' },
    { name: 'interface', label: 'Interface', required: true, placeholder: ifaces.find((i) => i.kind !== 'loopback')?.name || 'eth0' },
    { name: 'comment', label: 'Comment', placeholder: 'Management IP' },
  ], (v) => wbAppendStmt(String(v.address).includes(':') ? 'ipv6 address' : 'ip address', 'add', v),
    (v) => wbFormatStmt(String(v.address).includes(':') ? 'ipv6 address' : 'ip address', 'add', v));
  return el('div', { class: 'mg-card wb-win' },
    el('div', { class: 'wb-toolbar' }, btn('+ Add Address', addAddr, 'pri sm')),
    rows.length ? table(['Flags', 'Address', 'Interface', 'Family', 'Scope', 'Comment', ''], rows) : el('p', { class: 'muted small' }, 'No addresses read.'));
}

/* ── Section 4: IP → Routes ────────────────────────────────────────── */
function wbRenderRoutes(data) {
  const routes = data.net?.routes || [];
  const staged = wbStagedLines().filter((s) => s.path === 'ip route' || s.path === 'ipv6 route');
  const rows = [
    ...staged.map((s) => [wbFlags('STG'), el('span', { class: 'mono' }, s.attrs['dst-address'] || ''), el('span', { class: 'mono' }, s.attrs.gateway || ''), '', el('span', { class: 'mono' }, s.attrs.distance || '1'), s.path.startsWith('ipv6') ? 'IPv6' : 'IPv4', s.attrs.comment || '', btn('✕', () => wbRemoveStaged(s.idx), 'danger sm')]),
    ...routes.map((r) => [
      wbFlags('A', r.via ? 'S' : 'C'), el('span', { class: 'mono' }, r.dst || 'default'), el('span', { class: 'mono' }, r.via || 'connected'),
      el('span', { class: 'mono' }, r.dev || ''), el('span', { class: 'mono' }, r.metric != null ? String(r.metric) : ''),
      r.family === 6 || String(r.dst).includes(':') ? 'IPv6' : 'IPv4', '', '',
    ]),
  ];
  const addRoute = () => wbModalForm('Add Static Route', [
    { name: 'dst-address', label: 'Dst. Address / CIDR', required: true, placeholder: '0.0.0.0/0 or 10.90.0.0/16' },
    { name: 'gateway', label: 'Gateway IP', required: true, placeholder: '10.42.0.1' },
    { name: 'distance', label: 'Distance / Metric', placeholder: '1' },
    { name: 'comment', label: 'Comment', placeholder: 'Route to remote site' },
  ], (v) => wbAppendStmt(String(v['dst-address']).includes(':') ? 'ipv6 route' : 'ip route', 'add', v),
    (v) => wbFormatStmt(String(v['dst-address']).includes(':') ? 'ipv6 route' : 'ip route', 'add', v));
  return el('div', { class: 'mg-card wb-win' },
    el('div', { class: 'wb-toolbar' }, btn('+ Add Route', addRoute, 'pri sm')),
    rows.length ? table(['Flags', 'Dst. Address', 'Gateway', 'Interface', 'Distance', 'Family', 'Comment', ''], rows) : el('p', { class: 'muted small' }, 'No routes read.'));
}

/* ── Section 5: IP → DHCP & DNS ────────────────────────────────────── */
function wbRenderDhcpDns(data) {
  const net = data.net || {};
  const dns = net.dns?.nameservers || [];
  const cfg = net.config;
  const leases = data.dev?.facts?.leases || [];
  const staged = wbStagedLines();
  const stgDns = staged.filter((s) => s.path === 'ip dns');
  const stgDhcp = staged.filter((s) => s.path.startsWith('ip dhcp-'));

  const setDns = () => wbModalForm('Configure DNS Servers', [
    { name: 'servers', label: 'DNS Servers (comma-separated)', required: true, placeholder: '1.1.1.1,9.9.9.9', value: dns.join(',') },
    { name: 'allow-remote-requests', label: 'Allow Remote Requests', options: ['no', 'yes'], value: 'no' },
    { name: 'domain', label: 'Search Domain', placeholder: 'lan.example' },
  ], (v) => wbAppendStmt('ip dns', 'set', v), (v) => wbFormatStmt('ip dns', 'set', v));
  const addDhcpClient = () => wbModalForm('Add DHCP Client', [
    { name: 'interface', label: 'Interface', required: true, placeholder: 'eth0' },
    { name: 'add-default-route', label: 'Add Default Route', options: ['yes', 'no'], value: 'yes' },
    { name: 'use-peer-dns', label: 'Use Peer DNS', options: ['yes', 'no'], value: 'yes' },
    { name: 'disabled', label: 'Disabled', options: ['no', 'yes'], value: 'no' },
  ], (v) => wbAppendStmt('ip dhcp-client', 'add', v), (v) => wbFormatStmt('ip dhcp-client', 'add', v));
  const addLease = () => wbModalForm('Add Static DHCP Lease', [
    { name: 'address', label: 'IP Address', required: true, placeholder: '10.42.0.50' },
    { name: 'mac-address', label: 'MAC Address', required: true, placeholder: 'AA:BB:CC:DD:EE:FF' },
    { name: 'server', label: 'DHCP Server Name', placeholder: 'dhcp1' },
    { name: 'comment', label: 'Comment', placeholder: 'NAS static lease' },
  ], (v) => wbAppendStmt('ip dhcp-server lease', 'add', v), (v) => wbFormatStmt('ip dhcp-server lease', 'add', v));

  const kids = [
    el('div', { class: 'wb-toolbar' }, btn('Set DNS', setDns, 'pri sm'), btn('+ DHCP Client', addDhcpClient, 'sm'), btn('+ Static Lease', addLease, 'sm')),
    el('div', { class: 'mg-cols' },
      el('div', { class: 'wb-subcard' }, el('h3', { class: 'wb-h3' }, 'DNS Resolvers'),
        el('p', { class: 'mono small' }, dns.join(', ') || 'none read'),
        ...stgDns.map((s) => el('div', { class: 'wb-staged-row' }, wbFlags('STG'), el('code', { class: 'small' }, s.raw), btn('✕', () => wbRemoveStaged(s.idx), 'danger sm')))),
      el('div', { class: 'wb-subcard' }, el('h3', { class: 'wb-h3' }, 'Staged DHCP'),
        stgDhcp.length ? el('div', {}, ...stgDhcp.map((s) => el('div', { class: 'wb-staged-row' }, wbFlags('STG'), el('code', { class: 'small' }, s.raw), btn('✕', () => wbRemoveStaged(s.idx), 'danger sm'))))
          : el('p', { class: 'muted small' }, 'No staged DHCP changes.'))),
  ];
  if (leases.length) {
    kids.push(el('h3', { class: 'wb-h3', style: 'margin-top:12px' }, `DHCP Leases (${leases.length})`),
      table(['Flags', 'Address', 'MAC', 'Hostname'], leases.map((l) => [wbFlags(l.static ? 'S' : 'D'), el('span', { class: 'mono' }, l.ip || ''), el('span', { class: 'mono' }, l.mac || ''), l.name || ''])));
  }
  if (cfg && cfg.interfaces) {
    const entries = Object.entries(cfg.interfaces).filter(([n]) => n !== 'lo');
    if (entries.length) {
      kids.push(el('h3', { class: 'wb-h3', style: 'margin-top:12px' }, `Persistent Config (${cfg.manager || 'files'})`),
        table(['Interface', 'File', 'DHCP', 'Addresses', 'Routes'], entries.map(([n, c]) => [
          el('span', { class: 'mono' }, n), el('span', { class: 'mono small muted' }, c.source || ''),
          ['4', '6'].filter((f) => c[`dhcp${f}`]).map((f) => `IPv${f}`).join(', ') || 'static',
          el('span', { class: 'mono small' }, (c.addresses || []).join(', ')),
          el('span', { class: 'mono small' }, (c.routes || []).map((r) => `${r.to || 'default'} via ${r.via || ''}`).join(', ')),
        ])));
    }
  }
  return el('div', { class: 'mg-card wb-win' }, ...kids);
}

/* ── Section 6: IP → Neighbors / ARP ───────────────────────────────── */
function wbRenderNeighbors(data) {
  const nbrs = data.net?.neighbours || [];
  const disc = data.dev?.facts?.discovered || [];
  const tblHost = el('div', {});
  const qIn = el('input', { type: 'search', value: WB.find, placeholder: 'Filter IP, MAC, interface, vendor…', 'aria-label': 'Filter neighbors', oninput: () => { WB.find = qIn.value; drawNbrs(); } });
  const allRows = [
    ...disc.map((n) => [wbFlags('D'), el('span', { class: 'mono' }, n.ip || ''), el('span', { class: 'mono' }, n.mac || ''), el('span', { class: 'mono' }, n.via || ''), n.name || '', n.platform || 'LLDP/MNDP']),
    ...nbrs.map((n) => [wbFlags('C'), el('span', { class: 'mono' }, n.ip || ''), el('span', { class: 'mono' }, n.mac || ''), el('span', { class: 'mono' }, n.dev || ''), n.state || '', 'ARP/NDP']),
  ];
  function drawNbrs() {
    const q = WB.find.trim().toLowerCase();
    const rows = allRows.filter((r) => !q || r.map((x) => (x instanceof Node ? x.textContent : String(x))).join(' ').toLowerCase().includes(q));
    tblHost.replaceChildren(rows.length ? table(['Flags', 'Address', 'MAC Address', 'Interface', 'Identity / State', 'Source'], rows) : el('p', { class: 'muted small' }, 'No neighbors or ARP entries read.'));
  }
  drawNbrs();
  return el('div', { class: 'mg-card wb-win' }, el('div', { class: 'wb-toolbar' }, qIn), tblHost);
}

/* ── Main WinBox Entry Point ───────────────────────────────────────── */
async function openWinBox(section = 'firewall', push = true, filterText = undefined) {
  WB.section = WB_TITLES[section] ? section : 'firewall';
  if (filterText !== undefined) WB.find = String(filterText || '');
  MG.view = 'winbox';
  if (typeof mgShowStage === 'function') mgShowStage('mg');
  if (push && !MG.applying) sfPushHash(sfFormatHash(['winbox', WB.section], { host: MG.target || '', q: WB.find.trim() }));
  document.querySelectorAll('#mgnav button').forEach((b) => b.removeAttribute('aria-current'));
  wbSyncNavActive();
  const [title, sub] = WB_TITLES[WB.section];
  $('#mgtitle').textContent = title;
  $('#mgsub').textContent = sub;
  const real = $('#mgview'), fresh = latest('manage');
  real.replaceChildren(el('p', { class: 'muted' }, 'Loading the network workbench…'));
  try {
    const fleet = await call('/api/fleet');
    if (!fresh()) return;
    WB.fleet = fleet;
    renderTree(fleet.machines);
    const machines = fleet.machines || [];
    if (!MG.target || !machines.some((m) => m.name === MG.target)) MG.target = machines[0]?.name || null;
    if (WB.shownTarget !== MG.target) {
      if (WB.drawer === 'apply') WB.drawer = '';
      WB.applyResult = null;
      WB.shownTarget = MG.target;
    }
    if (!MG.target) {
      real.replaceChildren(el('div', { class: 'mg-card' }, el('p', { class: 'muted' }, 'No scanned hosts or network devices yet. Scan a host or add a device under Devices.')));
      return;
    }
    const data = await wbLoadMachine(MG.target);
    if (!fresh()) return;
    const renderers = {
      firewall: wbRenderFirewall,
      interfaces: wbRenderInterfaces,
      addresses: wbRenderAddresses,
      routes: wbRenderRoutes,
      dhcpdns: wbRenderDhcpDns,
      neighbors: wbRenderNeighbors,
    };
    real.replaceChildren(wbTopBar(fleet, data), wbActionDrawer(data), renderers[WB.section](data));
  } catch (err) {
    if (fresh()) real.replaceChildren(el('p', { class: 'bad' }, err.message));
  }
}
