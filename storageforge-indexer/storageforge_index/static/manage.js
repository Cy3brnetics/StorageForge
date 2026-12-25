'use strict';
/* Management planner: every machine StorageForge manages, hosts and network devices alike, and one way to change them. Write in the one network language, see what it becomes on the
   target, ask what it would do to a path, and then report and apply: a device through its rollback timer, a Linux host through Changes and a signed deploy. DOM APIs only. */

const MG = { view: 'fleet', me: null, device: null, draft: '', target: null, platforms: {}, fleetKind: '', fleetFind: '', devSec: 'all', devFwFind: '', trafficFind: '' };
const VIEWS = [['dash', 'Dashboard'], ['topology', 'Topology'], ['fleet', 'Fleet'], ['devices', 'Devices'], ['compose', 'Compose'], ['changes', 'Changes'], ['traffic', 'Traffic']];
const WANT = { dash: 'devices.view', topology: 'devices.view', fleet: 'devices.view', devices: 'devices.view', compose: 'devices.view', changes: 'devices.view', traffic: 'netscan.view', map: 'map.view', scan: 'netscan.view' };      // the map's own APIs ask for map.view
const TARGETS = ['routeros', 'nftables', 'iptables', 'firewalld', 'ufw', 'openwrt', 'pfsense', 'cisco', 'networkd', 'networkmanager'];
const btn = (label, fn, cls = '') => sfOnClick(el('button', { type: 'button', class: `mg-btn ${cls}` }, label), fn);      // busy while an async handler runs
const when = (t) => (t ? fmtTime(t) : 'not yet');
sfUnsaved({ id: 'compose', label: 'the network language you were writing', kept: true, dirty: () => !!MG.draft && MG.draft !== EXAMPLE });      // and it is kept in this browser as it is typed

// The kernel's api() does what this page used to do for itself (the 401, the password dialog, the host key), so this only keeps the shape its views were written for: JSON in, JSON out.
async function call(path, method = 'GET', body = undefined) {
  const res = await api(path, { method, headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  return res.json().catch(() => ({}));
}

function table(heads, rows, onpick) {
  return el('div', { class: 'mg-table' }, el('table', {},
    el('thead', {}, el('tr', {}, heads.map((h) => el('th', {}, h)))),
    el('tbody', {}, rows.map((r, i) => el('tr', onpick ? { class: 'pick', onclick: () => onpick(i) } : {}, r.map((c) => el('td', {}, c ?? '')))))));
}

/* /manage's place is in its URL (UX-08): #/compose, #/devices?device=gw, #/map, #/scan, or #/winbox/firewall?host=nas. The old #device=gw and #add=10.0.0.1 are still read. */
function manageHash() {
  if (MG.view === 'winbox' && typeof WB !== 'undefined') return sfFormatHash(['winbox', WB.section || 'firewall'], { host: MG.target || '', q: (WB.find || '').trim() });
  if (MG.view === 'map') return sfFormatHash(['map'], typeof mapRouteParams === 'function' ? mapRouteParams() : {});
  if (MG.view === 'scan') return sfFormatHash(['scan']);
  if (MG.view === 'topology' && typeof TP !== 'undefined') return sfFormatHash(['topology'], TP.focus ? { focus: TP.focus, hops: String(TP.hops) } : {});
  return sfFormatHash([MG.view], { device: MG.view === 'devices' ? MG.device : '' });
}
function mgMapRouteSync(replace = false) {
  if (MG.view !== 'map') return;
  if (replace) sfReplaceHash(manageHash());
  else sfPushHash(manageHash());
}
function manageRead() {
  const p = sfParseHash();
  if (!p.legacy && p.parts.length) {
    if (p.parts[0] === 'winbox' && can('devices.view')) {
      return { view: 'winbox', wb: p.parts[1] || 'firewall', host: p.q.get('host') || null, wbq: p.q.get('q') || '', device: null, add: null, q: p.q };
    }
    if ((p.parts[0] === 'map' || p.parts[0] === 'scan') && can(WANT[p.parts[0]])) {
      return { view: p.parts[0], device: null, add: null, q: p.q };
    }
    return { view: VIEWS.some(([id]) => id === p.parts[0] && can(WANT[id])) ? p.parts[0] : null, device: p.q.get('device') || null, add: null, q: p.q };
  }
  return { view: p.q.get('device') || p.q.get('add') ? 'devices' : null, device: p.q.get('device'), add: p.q.get('add'), q: p.q };
}

function mgShowStage(kind) {
  const real = $('#mgview'), mv = $('#mapview'), sv = $('#netscanview');
  if (real) real.hidden = kind !== 'mg';
  if (mv) mv.hidden = kind !== 'map';
  if (sv) sv.hidden = kind !== 'scan';
  document.querySelector('.mg-main')?.classList.toggle('is-map', kind === 'map');
}

function setView(view) {
  if (view === 'winbox' && typeof openWinBox === 'function') { openWinBox(WB.section || 'firewall', !MG.applying); return; }
  MG.view = view;
  if (!MG.applying) sfPushHash(manageHash());
  const titles = { dash: 'Dashboard', topology: 'Topology', fleet: 'Fleet', devices: 'Devices', compose: 'Compose', changes: 'Changes', traffic: 'Traffic', map: 'Network Map', scan: 'Network Scan' };
  const sub = {
    dash: 'How the network stands, and what to handle first.',
    topology: 'How routers, switches, access points and hosts are cabled, from what they report.',
    fleet: 'Every machine this server knows, and how it stands.',
    devices: 'Routers, switches and firewalls.',
    compose: 'One language for every target. Nothing goes anywhere until you apply it.',
    changes: 'What was reported, applied, confirmed and rolled back.',
    traffic: 'Interface counters over time, from readings only.',
    map: 'Networks, listeners, firewalls, peers and workloads across hosts — and who can reach what.',
    scan: 'What the opt-in network scanner found, linked back to what this server manages.',
  };
  $('#mgtitle').textContent = titles[view] || view;
  $('#mgsub').textContent = sub[view] || '';
  document.querySelectorAll('#mgnav button').forEach((b) => (b.dataset.v === view ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current')));
  if (typeof wbSyncNavActive === 'function') wbSyncNavActive();
  if (view === 'map') {
    mgShowStage('map');
    if (typeof loadMap === 'function') loadMap();
    return;
  }
  if (view === 'scan') {
    mgShowStage('scan');
    if (typeof loadNetScan === 'function') loadNetScan();
    return;
  }
  mgShowStage('mg');
  const real = $('#mgview'), fresh = latest('manage');
  real.replaceChildren(el('p', { class: 'muted' }, 'Loading…'));
  const box = { replaceChildren: (...kids) => { if (fresh()) real.replaceChildren(...kids); } };      // a slow view never lands on top of the view chosen after it
  if (view !== 'dash' && typeof ND !== 'undefined') clearTimeout(ND.timer);
  ({ dash: viewDash, topology: viewTopology, fleet: viewFleet, devices: viewDevices, compose: viewCompose, changes: viewChanges, traffic: viewTraffic })[view](box).catch((err) => box.replaceChildren(el('p', { class: 'bad' }, err.message)));
}

function renderTree(machines) {
  const tree = $('#mg-tree');
  if (!tree) return;
  const devs = (machines || []).filter((m) => m.kind === 'device');
  const hosts = (machines || []).filter((m) => m.kind !== 'device');
  const item = (m, isDev) => {
    const active = MG.view === 'winbox'
      ? MG.target === m.name
      : isDev ? (MG.view === 'devices' && MG.device === m.name) : (MG.view === 'compose' && MG.target === m.name);
    const badge = m.error ? el('span', { class: 'bad small' }, 'err') : m.exposed ? el('span', { class: 'warn small' }, String(m.exposed)) : textNode(m.backends?.[0] || '');
    return el('button', { type: 'button', 'aria-current': active ? 'true' : null, title: `${m.name} (${m.label})`, onclick: () => {
      if (MG.view === 'winbox' && typeof openWinBox === 'function') { MG.target = m.name; openWinBox(WB.section); }
      else if (isDev) { MG.device = m.name; setView('devices'); }
      else if (typeof openWinBox === 'function') { MG.target = m.name; openWinBox('firewall'); }
      else { MG.target = m.name; setView('compose'); }
    } }, el('span', { class: 'mono' }, m.name), badge);
  };
  const textNode = (s) => el('span', { class: 'muted small' }, s);
  const parts = [];
  if (devs.length) parts.push(el('div', { class: 'mg-tree-grp' }, el('span', { class: 'mg-tree-lbl' }, `Devices (${devs.length})`), ...devs.map((m) => item(m, true))));
  if (hosts.length) parts.push(el('div', { class: 'mg-tree-grp' }, el('span', { class: 'mg-tree-lbl' }, `Hosts (${hosts.length})`), ...hosts.map((m) => item(m, false))));
  tree.replaceChildren(...parts);
}

// ── fleet ───────────────────────────────────────────────────────────
async function viewFleet(box) {
  const f = await call('/api/fleet');
  renderTree(f.machines);
  const devices = f.machines.filter((m) => m.kind === 'device');
  const stat = (n, label, cls) => el('div', { class: 'mg-stat' }, el('b', { class: cls || '' }, String(n)), el('span', {}, label));
  const exposed = f.machines.reduce((a, m) => a + (m.exposed || 0), 0);
  const kids = [el('div', { class: 'mg-stats' }, stat(f.machines.length - devices.length, 'Hosts'), stat(devices.length, 'Network devices'), stat(f.forwards.length, 'Port forwards'), stat(exposed, 'Exposed to any address', exposed ? 'warn' : ''), stat(f.pending.length, 'Changes on a timer', f.pending.length ? 'warn' : ''))];
  if (f.warnings.length) kids.push(el('div', { class: 'mg-card' }, el('h2', {}, 'Worth knowing'), f.warnings.map((w) => el('p', { class: w.level === 'warn' ? 'warn' : 'muted' }, w.text))));
  if (f.anomalies.length) kids.push(el('div', { class: 'mg-card' }, el('h2', {}, 'Traffic out of the ordinary'), f.anomalies.map((a) => el('p', { class: 'warn' }, `${a.host} ${a.iface}: ${a.text}`))));
  if (f.pending.length) kids.push(el('div', { class: 'mg-card' }, el('h2', {}, 'Changes on a timer'), pendingRows(f.pending)));

  const tableHost = el('div', {});
  const kSel = el('select', { 'aria-label': 'Filter machines by type', onchange: () => { MG.fleetKind = kSel.value; drawMachines(); } },
    new Option('All machines', ''), new Option('Network devices', 'device'), new Option('Linux hosts', 'host'),
    new Option('WAN-exposed (>0)', 'exposed'), new Option('Firewall unread / error', 'unread'));
  kSel.value = MG.fleetKind;
  const qIn = el('input', { type: 'search', value: MG.fleetFind, placeholder: 'Filter name, OS, IP, backend…', 'aria-label': 'Filter fleet', oninput: () => { MG.fleetFind = qIn.value; drawMachines(); } });
  const bar = el('div', { class: 'pve-toolbar' }, kSel, qIn,
    can('devices.manage') ? btn('+ Add device', () => setView('devices'), 'sm') : null,
    can('devices.view') ? el('a', { class: 'mg-btn', href: '#/map' }, 'Network map') : null,
    can('netscan.view') ? el('a', { class: 'mg-btn', href: '#/scan' }, 'Network scan') : null,
    el('a', { class: 'mg-btn', href: '/#tab=infra' }, 'Infra & VMs'));
  function drawMachines() {
    const q = MG.fleetFind.trim().toLowerCase();
    const list = f.machines.filter((m) => {
      if (MG.fleetKind === 'device' && m.kind !== 'device') return false;
      if (MG.fleetKind === 'host' && m.kind === 'device') return false;
      if (MG.fleetKind === 'exposed' && !(m.exposed > 0)) return false;
      if (MG.fleetKind === 'unread' && m.firewall_read && !m.error) return false;
      return !q || `${m.name} ${m.label} ${m.os || ''} ${m.address || ''} ${(m.backends || []).join(' ')}`.toLowerCase().includes(q);
    });
    tableHost.replaceChildren(table(['Name', 'Kind', 'System', 'Address', 'Firewall', 'Rules', 'Forwards', 'Exposed', 'Read', ''], list.map((m) => [
      m.name, m.label, m.os || '', m.address || '', m.firewall_read ? (m.backends.join(', ') || 'none') : el('span', { class: 'warn' }, 'not read'), String(m.rules), String(m.nat), String(m.exposed ?? '-'), m.error ? el('span', { class: 'bad', title: m.error }, 'failed') : when(m.read_at),
      el('span', { class: 'mg-row' },
        btn('Firewall', (ev) => { ev.stopPropagation(); MG.target = m.name; if (typeof openWinBox === 'function') openWinBox('firewall'); else setView('compose'); }, 'pri sm'),
        m.kind === 'device' ? btn('Open', (ev) => { ev.stopPropagation(); MG.device = m.name; setView('devices'); }) : el('a', { class: 'mg-btn', href: `/#host=${encodeURIComponent(m.name)}&tab=rebuild` }, 'Config'),
        btn('Compose', (ev) => { ev.stopPropagation(); MG.target = m.name; setView('compose'); })),
    ])));
  }
  drawMachines();
  kids.push(el('div', { class: 'mg-card' }, el('h2', {}, 'Machines'), bar, tableHost));
  if (f.forwards.length) kids.push(el('div', { class: 'mg-card' }, el('h2', {}, 'Port forwards'), table(['Router', 'From outside', 'To', 'Their rules', 'Named'], f.forwards.map((x) => [x.device, `${x.proto}/${x.outside_port}${x.from_wan ? '' : ' (not from the WAN)'}`, `${x.to_addr}:${x.to_port}`, el('span', { class: x.verdict === 'accept' ? 'warn' : 'muted' }, x.verdict === 'accept' ? 'lets it through' : x.verdict === 'drop' ? 'stops it' : 'could not be worked out'), x.nat_rule]))));
  box.replaceChildren(...kids);
}

function pendingRows(rows) {
  return table(['Change', 'Device', 'State', 'Goes back at', ''], rows.map((c) => [`#${c.id}`, c.device, c.status, c.rollback_at ? fmtClock(c.rollback_at) : '', c.status === 'unconfirmed' && can('devices.apply') ? btn('Keep it', async () => { await call(`/api/devices/changes/${c.id}/confirm`, 'POST', {}); setView(MG.view); }, 'pri') : '']));
}

// ── devices ─────────────────────────────────────────────────────────
async function viewDevices(box) {
  const [list] = await Promise.all([call('/api/devices')]);
  MG.platforms = list.platforms;
  const kids = [];
  if (MG.device) {
    try { kids.push(await deviceCard(MG.device)); } catch (err) { kids.push(el('p', { class: 'bad' }, err.message)); }
  }
  kids.push(el('div', { class: 'mg-card' }, el('h2', {}, 'Devices'), list.devices.length ? table(['Name', 'System', 'Address', 'Through', 'Last read', ''], list.devices.map((d) => [d.name, d.label, `${d.address}:${d.port}`, el('span', {}, d.transport === 'telnet' ? el('span', { class: 'chip bad' }, 'Telnet, unencrypted') : 'SSH', d.legacy ? el('span', { class: 'chip warn' }, 'old ciphers') : null), d.last_error ? el('span', { class: 'bad' }, d.last_error.slice(0, 80)) : when(d.last_read_at), btn('Open', (ev) => { ev.stopPropagation(); MG.device = d.name; setView('devices'); })]), (i) => { MG.device = list.devices[i].name; setView('devices'); }) : el('p', { class: 'muted' }, 'No devices yet. Add one below.')));
  // The credentials route answers to devices.view to read and devices.manage to change, as the rest of /api/devices does.
  let credNames = [];
  try {
    const cr = await call('/api/devices/credentials');
    const creds = cr.credentials || [];
    credNames = creds.map((c) => c.name);
    kids.push(credentialsCard(creds));
  } catch (err) { kids.push(el('p', { class: 'bad small' }, `Stored device credentials: ${err.message}`)); }
  if (can('devices.manage')) kids.push(addForm(credNames, list.snmp || { auth: [], priv: [] }));
  box.replaceChildren(...kids);
}

function credentialsCard(creds) {
  // Whether an enable or privacy password is set is sealed with the password, so the list can only say when the credential was stored.
  const rows = creds.length ? table(['Name', 'Username', 'Stored', ''], creds.map((c) => [
    c.name, c.username || '(SNMP community)', when(c.rotated_at || c.created_at),
    can('devices.manage') ? btn('Remove', async () => {
      if (!(await confirmDialog({ title: `Remove credential ${c.name}?`, confirm: 'Remove', danger: true, body: 'Devices naming this credential will stop using it until replaced.' }))) return;
      await call(`/api/devices/credentials/${encodeURIComponent(c.name)}`, 'DELETE');
      setView('devices');
    }, 'danger') : null,
  ])) : el('p', { class: 'muted small' }, 'No stored device credentials yet. Needed for password/Telnet/SNMP devices; SSH devices can use vault key bindings.');
  const addBox = [];
  if (can('devices.manage')) {
    const cname = el('input', { placeholder: 'sw-read', 'aria-label': 'Credential name' });
    const cuser = el('input', { placeholder: 'admin (blank for SNMPv2c)', 'aria-label': 'Username' });
    const cpass = el('input', { type: 'password', placeholder: 'password or SNMP community', 'aria-label': 'Password' });
    const cenable = el('input', { type: 'password', placeholder: 'optional (Cisco enable / SNMPv3 priv)', 'aria-label': 'Enable or priv password' });
    const cmsg = el('p', { class: 'small muted' });
    const fld = (label, input) => el('label', { class: 'fld' }, label, input);
    addBox.push(el('div', { class: 'mg-row', style: 'margin-top:8px' }, fld('Name', cname), fld('Username', cuser), fld('Password / Community', cpass), fld('Enable / Priv', cenable),
      btn('Save credential', async () => {
        try {
          await call('/api/devices/credentials', 'POST', { name: cname.value.trim(), username: cuser.value.trim(), password: cpass.value, enable: cenable.value || null });
          cpass.value = ''; cenable.value = '';
          setView('devices');
        } catch (err) { cmsg.textContent = err.message; cmsg.className = 'small bad'; }
      }, 'pri')), cmsg);
  }
  return el('details', { class: 'mg-card' }, el('summary', {}, el('b', {}, `Stored device credentials (${creds.length})`)), rows, ...addBox);
}

function addForm(credNames = [], snmp = { auth: [], priv: [] }) {
  const name = el('input', { placeholder: 'gw-01', 'aria-label': 'Name' });
  const address = el('input', { placeholder: '10.0.0.1', 'aria-label': 'Address', value: MG.addAddress || '' });
  const platform = el('select', { 'aria-label': 'System' }, Object.entries(MG.platforms).map(([k, v]) => el('option', { value: k }, v)));
  const transport = el('select', { 'aria-label': 'Through' }, el('option', { value: 'default' }, 'SSH'), el('option', { value: 'cli' }, 'SSH terminal'), el('option', { value: 'telnet' }, 'Telnet'));
  const user = el('input', { placeholder: 'from the key binding', 'aria-label': 'Read as' });
  const cred = el('input', { placeholder: 'none: use a key', 'aria-label': 'Stored credential', list: 'mg-creds-dl' });
  const credDl = el('datalist', { id: 'mg-creds-dl' }, credNames.map((n) => el('option', { value: n })));
  const wan = el('input', { placeholder: 'worked out from its default route', 'aria-label': 'WAN interfaces' });
  const legacy = el('input', { type: 'checkbox', 'aria-label': 'Old SSH ciphers' });
  // SNMPv3 only: a credential with a user name is read with these, its password as the auth passphrase and enable as the privacy one.
  const choices = (list, label) => el('select', { 'aria-label': label }, el('option', { value: '' }, 'default'), list.map((p) => el('option', { value: p }, p)));
  const snmpAuth = choices(snmp.auth, 'SNMPv3 auth');
  const snmpPriv = choices(snmp.priv, 'SNMPv3 privacy');
  const msg = el('p', { class: 'small muted' }, 'Reading uses the `scan` key binding for this address, changing uses the `deploy` one: bind a read-only account to the first.');
  const fld = (label, input) => el('label', { class: 'fld' }, label, input);
  const snmpFields = [fld('SNMPv3 auth', snmpAuth), fld('SNMPv3 privacy', snmpPriv)];
  // label.fld sets display, which beats [hidden], so the SNMP fields are shown and hidden by style.
  const syncSnmp = () => { const on = platform.value === 'snmp'; snmpFields.forEach((f) => { f.style.display = on ? '' : 'none'; }); if (!on) { snmpAuth.value = ''; snmpPriv.value = ''; } };
  platform.addEventListener('change', syncSnmp);
  syncSnmp();
  return el('div', { class: 'mg-card' }, el('h2', {}, 'Add a device'), el('div', { class: 'mg-row' }, fld('Name', name), fld('Address', address), fld('System', platform), fld('Through', transport), fld('Read as', user), fld('Stored credential', cred), credDl, ...snmpFields, fld('WAN interfaces', wan), fld('Old SSH ciphers', legacy),
    btn('Add', async () => {
      try {
        const d = await call('/api/devices', 'POST', { name: name.value.trim(), address: address.value.trim(), platform: platform.value, transport: transport.value, username: user.value.trim() || null, credential: cred.value.trim() || null, wan: wan.value.split(/[\s,]+/).filter(Boolean), legacy: legacy.checked, snmp_auth: snmpAuth.value || null, snmp_priv: snmpPriv.value || null });
        MG.device = d.name; MG.addAddress = ''; setView('devices');
      } catch (err) { msg.textContent = err.message; msg.className = 'small bad'; }
    }, 'pri')), msg);
}

async function deviceCard(name) {
  const data = await call(`/api/devices/${encodeURIComponent(name)}`);
  const d = data.device, net = data.network || {}, facts = data.facts || {}, fw = data.firewall;
  const out = el('p', { class: 'small muted' }, d.last_error ? `Last read failed: ${d.last_error}` : `Read ${when(d.last_read_at)}`);
  const head = el('div', { class: 'mg-row' },
    el('b', {}, d.name), el('span', { class: 'chip' }, d.label), facts.version ? el('span', { class: 'chip' }, facts.version) : null, !d.encrypted ? el('span', { class: 'chip bad' }, 'Telnet: unencrypted') : null,
    can('devices.manage') ? btn('Read now', async () => { out.textContent = 'Reading…'; try { await call(`/api/devices/${encodeURIComponent(d.name)}/read`, 'POST', {}); setView('devices'); } catch (err) { out.textContent = err.message; out.className = 'small bad'; } }, 'pri') : null,
    btn('Firewall', () => { MG.target = d.name; if (typeof openWinBox === 'function') openWinBox('firewall'); else setView('compose'); }),
    btn('Compose', () => { MG.target = d.name; setView('compose'); }),
    el('a', { class: 'mg-btn', href: `#/topology?focus=${encodeURIComponent(`dev:${d.name}`)}&hops=1` }, 'Topology'),
    el('a', { class: 'mg-btn', href: `#/map?filter=${encodeURIComponent(d.name)}` }, 'On the map'),
    d.platform === 'routeros' && can('devices.apply') ? btn(t('mgw.sf.button'), () => serviceFrom(d, svcOut)) : null,
    can('devices.manage') ? btn('Remove', async () => { await call(`/api/devices/${encodeURIComponent(d.name)}`, 'DELETE'); MG.device = null; setView('devices'); }, 'danger') : null);
  const svcOut = el('div', {});
  const nonLo = (net.interfaces || []).filter((i) => i.kind !== 'loopback');
  const portsGrid = nonLo.length ? el('div', { class: 'pve-ports' }, ...nonLo.map((i) => {
    const up = String(i.state).toLowerCase() === 'up';
    const addrs = (i.addresses || []).filter((a) => a.scope !== 'link').map((a) => `${a.ip}/${a.prefix}`);
    return el('div', { class: `pve-port ${up ? 'up' : 'down'}` },
      el('div', { class: 'pve-port-hd' }, el('b', { class: 'mono' }, i.name), el('span', { class: up ? 'ok small' : 'bad small' }, i.state || '?')),
      el('span', { class: 'pve-port-meta' }, `${i.kind}${i.vlan_id ? ` · vlan ${i.vlan_id}` : ''}${i.master ? ` · → ${i.master}` : ''}`),
      el('span', { class: 'pve-port-meta' }, addrs.join(', ') || i.mac || 'no IP'));
  })) : null;
  const ifaces = table(['Interface', 'Kind', 'State', 'Addresses', 'MAC', 'In'], nonLo.map((i) => [i.name, i.kind + (i.vlan_id ? ` ${i.vlan_id}` : ''), i.state, (i.addresses || []).filter((a) => a.scope !== 'link').map((a) => `${a.ip}/${a.prefix}`).join(', '), i.mac || '', i.master || '']));
  const routes = table(['To', 'Via', 'Interface', 'Distance'], (net.routes || []).filter((r) => r.family === 4).map((r) => [r.dst, r.via || 'attached', r.dev || '', String(r.metric ?? '')]));
  const seen = [...(facts.discovered || []).map((n) => [n.name || n.ip || '', n.ip || '', n.platform || '', n.via || '', 'discovery']), ...(facts.leases || []).map((n) => [n.name || '', n.ip || '', n.mac || '', '', n.static ? 'lease (static)' : 'lease'])];

  const secNet = el('div', {}, portsGrid, el('div', { class: 'mg-cols' }, el('div', {}, el('h2', {}, 'Interfaces'), ifaces), el('div', {}, el('h2', {}, 'Routes'), routes)));
  const secSeen = seen.length ? el('div', {}, el('h2', {}, 'What it knows about'), table(['Name', 'Address', 'Detail', 'On', 'From'], seen)) : el('div', {});
  let secFw = null;
  if (fw) {
    const fwTbl = el('div', {});
    const fwIn = el('input', { type: 'search', value: MG.devFwFind, placeholder: 'Filter rules by chain, port, comment…', 'aria-label': 'Filter device rules', oninput: () => { MG.devFwFind = fwIn.value; drawFw(); } });
    function drawFw() {
      const q = MG.devFwFind.trim().toLowerCase();
      const filtered = (fw.rules || []).filter((r) => !q || `${r.chain} ${r.action || ''} ${r.proto || ''} ${(r.dports || []).join(',')} ${r.saddr || ''} ${r.daddr || ''} ${r.iif || ''} ${r.oif || ''} ${r.comment || ''}`.toLowerCase().includes(q));
      fwTbl.replaceChildren(table(['Chain', 'Verdict', 'Protocol', 'Port', 'From', 'To', 'In', 'Out', 'Named', ''], filtered.map((r) => [r.chain, r.action || '', r.proto || '', (r.dports || []).map((p) => (Array.isArray(p) ? p.join('-') : p)).join(','), r.saddr || r.not_saddr && `not ${r.not_saddr}` || '', r.daddr || '', r.iif || '', r.oif || '', r.comment || '', (r.unmodelled || []).length ? el('span', { class: 'warn' }, 'not fully read') : ''])));
    }
    drawFw();
    secFw = el('details', { open: true }, el('summary', {}, `Firewall: ${(fw.rules || []).length} rules, ${(fw.nat || []).length} NAT`), el('div', { class: 'mg-row', style: 'margin:8px 0' }, fwIn), fwTbl);
  }
  const secCfg = el('div', {},
    data.dsl ? el('details', {}, el('summary', {}, 'In the one language'), el('pre', {}, data.dsl)) : null,
    facts.config ? el('details', {}, el('summary', {}, 'Saved configuration'), el('pre', {}, facts.config)) : null);

  const tabs = [['all', 'All sections'], ['net', 'Interfaces & Routes'], ['seen', `Neighbours & Leases (${seen.length})`], ['fw', `Firewall (${(fw?.rules || []).length})`], ['cfg', 'DSL & Config']];
  const seg = el('div', { class: 'mg-seg' }, ...tabs.map(([id, label]) => el('button', { type: 'button', 'aria-pressed': String(MG.devSec === id), onclick: () => { MG.devSec = id; syncSec(); } }, label)));
  function syncSec() {
    seg.querySelectorAll('button').forEach((b, idx) => b.setAttribute('aria-pressed', String(tabs[idx][0] === MG.devSec)));
    secNet.hidden = MG.devSec !== 'all' && MG.devSec !== 'net';
    secSeen.hidden = MG.devSec !== 'all' && MG.devSec !== 'seen';
    if (secFw) secFw.hidden = MG.devSec !== 'all' && MG.devSec !== 'fw';
    secCfg.hidden = MG.devSec !== 'all' && MG.devSec !== 'cfg';
  }
  syncSec();
  const kex = d.encrypted && d.platform !== 'snmp' && typeof pqKexLine === 'function' ? pqKexLine('device', d.name) : null;      // its SSH key exchange (pqsshview.js)
  return el('div', { class: 'mg-card' }, head, out, svcOut, kex, el('div', { style: 'margin:8px 0' }, seg),
    (net.unreadable || []).length ? el('p', { class: 'warn small' }, `Could not read: ${net.unreadable.join(', ')}`) : null,
    secNet, secSeen, secFw, secCfg);
}

/* ros-service-from (mgmtgw.py): the device's administration services let in from its management subnet's gateways alone, and the
   break-glass addresses given. A report first, then an apply under the device's own rollback timer, as any change. */
async function serviceFrom(d, box) {
  const f = await formDialog({ title: t('mgw.sf.h', { device: d.name }), body: t('mgw.sf.body'),
    fields: [{ name: 'breakglass', label: t('mgw.sf.breakglass'), maxlength: 400, placeholder: '192.168.88.10' }], confirm: t('mgw.sf.check') });
  if (!f) return;
  try {
    const rep = await call(`/api/devices/${encodeURIComponent(d.name)}/service-from`, 'POST', { breakglass: f.breakglass || '' });
    if (rep.error) { box.replaceChildren(el('p', { class: 'bad' }, rep.error)); return; }
    const secs = el('input', { type: 'number', min: 60, max: 3600, value: 180, 'aria-label': t('mgw.sf.secs'), size: 6 });
    const hold = el('input', { type: 'checkbox', 'aria-label': t('mgw.sf.hold') });
    const state = el('p', { class: 'small muted' });
    const parts = [el('h2', {}, t('mgw.sf.report', { device: d.name })), el('p', { class: 'small' }, t('mgw.sf.through', { subnet: rep.subnet, gateways: rep.gateways.join(', ') })),
      el('pre', {}, rep.native)];
    if (rep.cuts_off?.cuts) parts.push(el('p', { class: 'bad' }, t('mgw.sf.cuts', { why: rep.cuts_off.why })));
    else if (rep.cuts_off?.cuts === null) parts.push(el('p', { class: 'warn' }, t('mgw.sf.unknown', { why: rep.cuts_off.why })));
    else if (rep.cuts_off?.why) parts.push(el('p', { class: 'small muted' }, rep.cuts_off.why));
    if (rep.can_apply) {
      parts.push(el('div', { class: 'mg-row' }, el('label', { class: 'fld' }, t('mgw.sf.secs'), secs), el('label', { class: 'fld' }, t('mgw.sf.hold'), hold),
        btn(t('mgw.sf.apply'), async () => {
          state.textContent = t('mgw.sf.applying');
          try {
            const r = await call(`/api/devices/changes/${rep.id}/apply`, 'POST', { rollback: Number(secs.value), hold: hold.checked });
            follow(rep.id, state);
            state.textContent = r.error || r.message || t('mgw.sf.applied', { at: fmtClock(r.rollback_at) });
          } catch (err) { state.textContent = err.message; state.className = 'small bad'; }
        }, rep.cuts_off?.cuts ? 'danger' : 'pri')), state);
    }
    box.replaceChildren(el('div', { class: 'mg-card' }, parts));
  } catch (err) { box.replaceChildren(el('p', { class: 'bad' }, err.message)); }
}

// ── compose ─────────────────────────────────────────────────────────
const EXAMPLE = '# Allow web from the LAN into the DMZ, and forward HTTPS in from the WAN\n/ip firewall filter add chain=forward in-interface=ether3 out-interface=ether4 protocol=tcp dst-port=80 action=accept comment="LAN to DMZ web"\n/ip firewall nat add chain=dstnat in-interface=ether2 protocol=tcp dst-port=443 action=dst-nat to-addresses=10.77.20.80 to-ports=443 comment="DMZ HTTPS"\n';

async function viewCompose(box) {
  const f = await call('/api/fleet');
  renderTree(f.machines);
  if (!MG.draft) MG.draft = sfRecall('sf.compose.draft', '', MG.me?.username);      // what was written before the page was reloaded, or the session ended
  const editor = el('textarea', { spellcheck: false, 'aria-label': 'Network language', value: MG.draft || EXAMPLE, oninput: () => { MG.draft = editor.value; sfStash('sf.compose.draft', MG.draft === EXAMPLE ? '' : MG.draft, MG.me?.username); } });
  const on = el('select', { 'aria-label': 'Machine' }, f.machines.map((m) => el('option', { value: m.name, selected: m.name === MG.target }, `${m.name} (${m.label})`)));
  const as = el('select', { 'aria-label': 'Show as' }, TARGETS.map((t) => el('option', { value: t }, t)));
  const native = el('pre', {}, ''); const notes = el('div', {});
  const machine = () => f.machines.find((m) => m.name === on.value);
  const syncTarget = () => { const m = machine(); if (m) as.value = m.target; };
  syncTarget();
  async function render() {
    notes.replaceChildren();
    try {
      const res = await call('/api/dsl/compile', 'POST', { dsl: editor.value, targets: [as.value] });
      const got = res.targets[as.value];
      native.textContent = got.text || '(nothing for this target)';
      notes.append(...(got.unsupported || []).map((u) => el('p', { class: 'warn small' }, `Line ${u.line} can't be written for ${as.value}: ${u.why}`)), ...(got.notes || []).map((n) => el('p', { class: 'muted small' }, n)));
    } catch (err) { native.textContent = ''; notes.replaceChildren(el('p', { class: 'bad' }, err.message)); }
  }
  on.addEventListener('change', () => { MG.target = on.value; syncTarget(); labelGo(); render(); });
  as.addEventListener('change', render);
  editor.addEventListener('input', () => { clearTimeout(MG.timer); MG.timer = setTimeout(render, 350); });

  const SNIPPETS = [
    ['+ Allow LAN SSH', '/ip firewall filter add chain=input src-address=10.0.0.0/8 protocol=tcp dst-port=22 action=accept comment="Admin SSH from LAN"'],
    ['+ Allow HTTPS', '/ip firewall filter add chain=input protocol=tcp dst-port=443 action=accept comment="Web UI HTTPS"'],
    ['+ Allow WireGuard', '/ip firewall filter add chain=input protocol=udp dst-port=51820 action=accept comment="WireGuard VPN"'],
    ['+ WAN Port Forward', '/ip firewall nat add chain=dstnat in-interface=ether1 protocol=tcp dst-port=443 action=dst-nat to-addresses=10.0.20.80 to-ports=443 comment="Reverse proxy"'],
    ['+ Drop External SMB', '/ip firewall filter add chain=input in-interface=ether1 protocol=tcp dst-port=445 action=drop comment="Block SMB from WAN"'],
  ];
  const insertSnippet = (line) => {
    editor.value = `${editor.value.replace(/\s*$/, '')}\n${line}\n`;
    MG.draft = editor.value;
    sfStash('sf.compose.draft', MG.draft === EXAMPLE ? '' : MG.draft, MG.me?.username);
    render();
  };
  const matrixBox = el('div', { class: 'stack' });
  const compareDialects = btn('Compare all target dialects', async () => {
    matrixBox.replaceChildren(el('p', { class: 'muted small' }, 'Compiling across all targets…'));
    try {
      const res = await call('/api/dsl/compile', 'POST', { dsl: editor.value, targets: TARGETS });
      matrixBox.replaceChildren(el('div', { class: 'mg-cols' }, ...TARGETS.map((t) => el('div', { class: 'mg-card' },
        el('b', {}, t), el('pre', {}, res.targets?.[t]?.text || '(nothing for this target)')))));
    } catch (err) { matrixBox.replaceChildren(el('p', { class: 'bad small' }, err.message)); }
  });

  const a = el('input', { placeholder: 'from', 'aria-label': 'From', size: 14 }), b = el('input', { placeholder: 'to', 'aria-label': 'To', size: 14 }), port = el('input', { placeholder: 'port', 'aria-label': 'Port', size: 6, inputmode: 'numeric' });
  const whatif = el('div', {});
  const verdict = (r) => el('span', { class: r.verdict === 'allowed' ? 'ok' : r.verdict === 'blocked' ? 'bad' : 'warn' }, r.verdict);
  const ask = btn('What would this do?', async () => {
    whatif.replaceChildren(el('p', { class: 'muted small' }, 'Working it out…'));
    try {
      const r = await call('/api/dsl/whatif', 'POST', { host: on.value, dsl: editor.value, from: a.value.trim(), to: b.value.trim(), port: Number(port.value) });
      const path = (q) => el('ol', { class: 'small' }, (q.hops || []).map((h) => el('li', {}, `${h.at}: ${h.what}${h.rule ? ` (${h.rule})` : ''}`)));
      whatif.replaceChildren(el('div', { class: 'mg-cols' }, el('div', {}, el('b', {}, 'Now: '), verdict(r.before), path(r.before)), el('div', {}, el('b', {}, 'After: '), verdict(r.after), path(r.after))), r.changed ? el('p', { class: 'warn' }, 'This changes the answer.') : el('p', { class: 'muted small' }, 'The answer stays the same.'), ...(r.after.blind_spots || []).map((s) => el('p', { class: 'muted small' }, s)));
    } catch (err) { whatif.replaceChildren(el('p', { class: 'bad' }, err.message)); }
  });

  const result = el('div', {});
  const secs = el('input', { type: 'number', min: 60, max: 3600, value: 180, 'aria-label': 'Rollback seconds', size: 6 });
  const hold = el('input', { type: 'checkbox', 'aria-label': 'Confirm it myself' });
  const go = btn('', async () => {
    result.replaceChildren(el('p', { class: 'muted small' }, 'Working it out…'));
    try {
      const m = machine();
      if (m.kind !== 'device') {
        const res = await call('/api/dsl/stage', 'POST', { host: m.name, dsl: editor.value });
        result.replaceChildren(el('p', { class: res.ok ? 'ok' : 'warn' }, res.ok ? `${res.tasks} steps are in Changes, in “Network: ${m.name}”, to check and deploy like any other.` : res.message), ...(res.left || []).map((x) => el('p', { class: 'warn small' }, `Not staged: ${x}`)), res.ok ? el('a', { class: 'mg-btn', href: `/#host=${encodeURIComponent(m.name)}&tab=changes` }, 'Open Changes') : '');
        return;
      }
      const rep = await call(`/api/devices/${encodeURIComponent(m.name)}/report`, 'POST', { dsl: editor.value });
      const parts = [el('h2', {}, `Report for ${m.name}`), el('pre', {}, rep.native)];
      if (rep.cuts_off?.cuts) parts.push(el('p', { class: 'bad' }, `This blocks the SSH the controller comes in on (${rep.cuts_off.rule}). The timer would take it back, and that is all that would.`));
      if (rep.cuts_off?.cuts === null) parts.push(el('p', { class: 'warn' }, `Whether this cuts the controller off can't be said: ${rep.cuts_off.why}.`));
      parts.push(...rep.unsupported.map((u) => el('p', { class: 'bad small' }, `Can't be written for this device: ${u.statement}. ${u.why}`)));
      const state = el('p', { class: 'small muted' });
      if (rep.can_apply && can('devices.apply')) {
        parts.push(el('div', { class: 'mg-row' }, el('label', { class: 'fld' }, 'Goes back after (seconds)', secs), el('label', { class: 'fld' }, 'I will confirm it myself', hold),
          btn('Apply', async () => {
            state.textContent = 'Planting the rollback and applying…';
            try {
              const r = await call(`/api/devices/changes/${rep.id}/apply`, 'POST', { rollback: Number(secs.value), hold: hold.checked });
              follow(rep.id, state);
              state.textContent = r.message || `Applied. It goes back at ${fmtClock(r.rollback_at)} unless confirmed.`;
            } catch (err) { state.textContent = err.message; state.className = 'small bad'; }
          }, rep.cuts_off?.cuts ? 'danger' : 'pri')), state);
      }
      result.replaceChildren(el('div', { class: 'mg-card' }, parts));
    } catch (err) { result.replaceChildren(el('p', { class: 'bad' }, err.message)); }
  }, 'pri');
  // the button says what it will do: a device is checked first, and a Linux host's rules become steps in Changes (UX-14)
  const labelGo = () => { go.textContent = machine()?.kind === 'device' ? 'Check' : 'Stage in Changes'; };
  labelGo();

  box.replaceChildren(
    el('div', { class: 'mg-card' }, el('div', { class: 'mg-row' }, el('label', { class: 'fld' }, 'On', on), el('label', { class: 'fld' }, 'Show as', as), go, btn('Load what it runs', async () => { try { const r = await call(`/api/dsl/of?host=${encodeURIComponent(on.value)}`);
      if (MG.draft && MG.draft !== EXAMPLE && MG.draft !== r.dsl && !(await confirmDialog({ title: 'Replace what you have written?', body: `The editor holds your own text. This puts what ${on.value} runs now in its place.`, confirm: 'Replace it', danger: true }))) return;
      editor.value = r.dsl; MG.draft = r.dsl; sfStash('sf.compose.draft', MG.draft, MG.me?.username); render(); } catch (err) { notes.replaceChildren(el('p', { class: 'bad' }, err.message)); } })),
      el('p', { class: 'small muted' }, 'On a device, Check reports what would be sent and whether it cuts the controller off, and Apply then has its own rollback timer. On a Linux host, Stage in Changes turns the rules into steps there, to check and deploy like any other.'),
      el('div', { class: 'mg-snippets' }, el('span', { class: 'small muted' }, 'Rule presets:'), ...SNIPPETS.map(([lbl, dsl]) => btn(lbl, () => insertSnippet(dsl))), compareDialects)),
    el('div', { class: 'mg-cols' }, el('div', { class: 'mg-card' }, el('h2', {}, 'What you write'), editor), el('div', { class: 'mg-card' }, el('h2', {}, 'What it becomes'), native, notes)),
    matrixBox,
    result,
    el('div', { class: 'mg-card' }, el('h2', {}, 'Try a path'), el('div', { class: 'mg-row' }, a, b, port, ask), whatif));
  render();
}

function follow(id, state) {
  const tick = async () => {
    try {
      const c = await call(`/api/devices/changes/${id}`);
      const says = { confirmed: ['ok', 'It answers, so the change was kept.'], 'rolled-back': ['warn', 'The device went back to what it had, and answers again.'], 'rolling-back': ['warn', 'The device stopped answering: its timer will take it back.'], lost: ['bad', 'The device has not answered since its timer ran out. Go and look at it.'] };
      if (says[c.status]) { state.className = `small ${says[c.status][0]}`; state.textContent = says[c.status][1]; }
      if (['confirmed', 'rolled-back', 'lost'].includes(c.status)) return;
    } catch { /* it comes back */ }
    setTimeout(tick, 5000);
  };
  setTimeout(tick, 3000);
}

// ── changes ─────────────────────────────────────────────────────────
async function viewChanges(box) {
  const list = await call('/api/devices');
  const rows = [];
  for (const d of list.devices) rows.push(...(await call(`/api/devices/${encodeURIComponent(d.name)}`)).changes);
  rows.sort((a, b) => b.id - a.id);
  const cls = { confirmed: 'ok', 'rolled-back': 'warn', 'rolling-back': 'warn', unconfirmed: 'warn', lost: 'bad' };
  box.replaceChildren(el('div', { class: 'mg-card' }, rows.length ? table(['#', 'Device', 'State', 'By', 'Reported', 'What'], rows.map((c) => [String(c.id), c.device, el('span', { class: `chip ${cls[c.status] || ''}` }, c.status), c.actor || '', when(c.created_at), el('details', {}, el('summary', {}, `${(c.statements || []).length} statements`), el('pre', {}, (c.statements || []).join('\n')), c.output ? el('p', { class: 'small muted' }, c.output) : null)])) : el('p', { class: 'muted' }, 'No changes yet.')));
}

// ── traffic ─────────────────────────────────────────────────────────
function spark(series, key) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'spark'); svg.setAttribute('viewBox', '0 0 180 28'); svg.setAttribute('aria-hidden', 'true');
  if (series.length > 1) {
    const max = Math.max(...series.map((s) => s[key]), 1);
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', series.map((s, i) => `${i ? 'L' : 'M'}${(i / (series.length - 1) * 178 + 1).toFixed(1)} ${(26 - s[key] / max * 24).toFixed(1)}`).join(' '));
    svg.append(path);
  }
  return svg;
}
const rate = (v) => (v == null ? '' : v > 1048576 ? `${(v / 1048576).toFixed(1)} MiB/s` : `${(v / 1024).toFixed(1)} KiB/s`);

async function viewTraffic(box) {
  const t = await call('/api/traffic');
  const toggle = can('netscan.run') ? btn(t.enabled ? 'Turn off' : 'Turn on', async () => { await call('/api/traffic/settings', 'POST', { enabled: !t.enabled }); setView('traffic'); }, t.enabled ? '' : 'pri') : null;
  const rxTotal = t.interfaces.reduce((a, i) => a + (i.latest?.rx_rate || 0), 0);
  const txTotal = t.interfaces.reduce((a, i) => a + (i.latest?.tx_rate || 0), 0);
  const errs = t.interfaces.filter((i) => (i.latest?.errors || 0) + (i.latest?.drops || 0) > 0).length;
  const kpi = (n, lbl, cls = '') => el('div', { class: `pve-kpi ${cls}` }, el('span', { class: 'pve-kpi-lbl' }, lbl), el('b', {}, n));
  const kids = [
    el('div', { class: 'pve-kpis' },
      kpi(String(t.interfaces.length), 'Monitored NICs', 'accent'),
      kpi(rate(rxTotal) || '0 KiB/s', 'Total Inbound'),
      kpi(rate(txTotal) || '0 KiB/s', 'Total Outbound'),
      kpi(String(errs), 'With Errors / Drops', errs ? 'warn' : 'ok')),
    el('div', { class: 'mg-card' }, el('div', { class: 'mg-row' }, el('b', {}, t.enabled ? 'Monitoring is on' : 'Monitoring is off'), toggle), el('p', { class: 'small muted' }, 'Sends nothing. Each number comes from a device’s own counters at an ordinary reading, every 5 minutes while this is on.'), el('p', { class: 'small muted' }, 'Looking for what else is on the network? The network scanner is a separate opt-in tool in this workspace, and it does send packets. ', el('a', { class: 'mg-btn', href: '#/scan' }, 'Open Scan'))),
  ];
  if (t.anomalies.length) kids.push(el('div', { class: 'mg-card' }, el('h2', {}, 'Out of the ordinary'), t.anomalies.map((a) => el('p', { class: 'warn' }, `${a.host} ${a.iface}: ${a.text}`))));
  if (t.interfaces.length) {
    const tblBox = el('div', {});
    const qIn = el('input', { type: 'search', value: MG.trafficFind, placeholder: 'Filter machine or interface…', 'aria-label': 'Filter interfaces', oninput: () => { MG.trafficFind = qIn.value; drawTbl(); } });
    function drawTbl() {
      const q = MG.trafficFind.trim().toLowerCase();
      const rows = t.interfaces.filter((i) => !q || `${i.host} ${i.iface}`.toLowerCase().includes(q));
      tblBox.replaceChildren(table(['Machine', 'Interface', 'In', '', 'Out', '', 'Errors', 'Drops'], rows.map((i) => [i.host, i.iface, rate(i.latest?.rx_rate), spark(i.series, 'rx_rate'), rate(i.latest?.tx_rate), spark(i.series, 'tx_rate'), String(i.latest?.errors ?? ''), String(i.latest?.drops ?? '')])));
    }
    drawTbl();
    kids.push(el('div', { class: 'mg-card' }, el('div', { class: 'pve-toolbar' }, qIn), tblBox));
  }
  box.replaceChildren(...kids);
}

function mgApplyMapQuery(q) {
  if (!q || typeof mapRouteParams !== 'function') return;
  const was = JSON.stringify(mapRouteParams());
  const preset = MP_MODES[q.get('mode')] ? q.get('mode') : q.get('layers') ? 'custom' : null;       // layers with no preset are ones picked by hand
  if (q.get('layers')) MP.layers = new Set(q.get('layers').split(','));
  if (preset) {
    if (MP_MODES[preset].layers) MP.layers = new Set(MP_MODES[preset].layers);
    if (preset !== MP.mode) MP.exposed = !!MP_MODES[preset].exposed;
    MP.mode = preset;
  }
  const filter = q.get('filter') || q.get('host') || '';
  if (filter || preset) MP.filter = filter.trim().toLowerCase();       // an address the map wrote names its filter when it has one
  if (JSON.stringify(mapRouteParams()) !== was) $('#mapview').replaceChildren();       // its bar shows the preset, the layers and the filter it was built with
}

// ── start ───────────────────────────────────────────────────────────
(async function start() {
  MG.me = await call('/api/me');
  // the scripts after this one (winbox.js, mapview.js, ...) may still be loading when the account arrives, and what follows needs them
  if (document.readyState === 'loading') await new Promise((done) => document.addEventListener('DOMContentLoaded', done, { once: true }));
  setMe(MG.me);
  const nav = $('#mgnav');
  for (const [id, label] of VIEWS) if (can(WANT[id])) { const b = el('button', { type: 'button', onclick: () => setView(id) }, label); b.dataset.v = id; nav.append(b); }
  if (typeof wbMountMenu === 'function') wbMountMenu();
  // the map and the scan are views of this page too, so a role with only map.view (the home tile, #/map) still lands somewhere
  const first = VIEWS.find(([id]) => can(WANT[id]))?.[0] || ['map', 'scan'].find((id) => can(WANT[id]));
  if (!first) { $('#mgview').replaceChildren(el('p', { class: 'muted' }, 'This account has no network access.')); return; }
  if (can('devices.view')) call('/api/fleet').then((f) => renderTree(f.machines || [])).catch(() => {});
  const at = manageRead();
  MG.applying = true;                                           // opening on what the URL says is not a step in the history
  if (at.device) MG.device = at.device;
  if (at.add) MG.addAddress = at.add;
  if (at.host) MG.target = at.host;
  if (at.wb && typeof WB !== 'undefined') { WB.section = at.wb; if (at.wbq != null) WB.find = at.wbq; }
  if (at.view === 'map') mgApplyMapQuery(at.q);
  if (at.view === 'topology' && typeof tpReadQuery === 'function') tpReadQuery(at.q);
  setView(at.view || first);
  MG.applying = false;
  sfReplaceHash(manageHash());
  addEventListener('hashchange', () => {                        // Back, Forward, a typed URL
    const r = manageRead();
    if (!r.view) return;
    MG.applying = true;
    MG.device = r.device;
    if (r.add) MG.addAddress = r.add;
    if (r.host) MG.target = r.host;
    if (r.wb && typeof WB !== 'undefined') { WB.section = r.wb; if (r.wbq != null) WB.find = r.wbq; }
    if (r.view === 'map') mgApplyMapQuery(r.q);
    if (r.view === 'topology' && typeof tpReadQuery === 'function') tpReadQuery(r.q);
    setView(r.view);
    MG.applying = false;
    sfReplaceHash(manageHash());
  });
})().catch((err) => $('#mgview').replaceChildren(el('p', { class: 'bad' }, err.message)));
