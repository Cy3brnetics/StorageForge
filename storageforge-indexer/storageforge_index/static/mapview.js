'use strict';
/* Map view: hosts as frames holding their interfaces, listeners and workloads, joined through subnets and placeholders. Derived
   from what hosts report, and drawn with SVG and DOM APIs only. Dashed means inferred. Colour on a listener is who can reach it,
   per configuration. Positions, layers and the filter can be saved as a view; the facts always come from the index. */

const MP = { layers: new Set(['network', 'services', 'workloads', 'firewall', 'access', 'manual', 'scan']), redact: false, filter: '', graph: null, sel: null, hover: null, mode: 'custom', at: null, group: 'host', layout: 'grid', scope: 'all', ghost: null, notes: [], coverage: null, trace: new Set(), collapsed: new Set(), expanded: new Set(), shutNow: new Set(),   // expanded: frames opened by hand on a large fleet, where they start shut
             view: { x: 0, y: 0, k: 1 }, positions: {}, styleRules: [], defaultApplied: false, exposed: false, loopback: false, neighbours: false, bridges: false, fitted: false, drag: null, rects: new Map(),
             sideOpen: true, open: {} };      // which cut lists are showing all their rows (see mapMore)
// Open a shut host frame, or shut an open one. On a large fleet frames start shut, so opening one is remembered in MP.expanded.
function mapToggleFrame(h) {
  const shut = MP.shutNow.has(h);
  if (shut) { MP.collapsed.delete(h); MP.expanded.add(h); } else { MP.collapsed.add(h); MP.expanded.delete(h); }
}
const MP_LAYERS = [['storage', 'Storage'], ['network', 'Network'], ['services', 'Services'], ['firewall', 'Firewall'], ['workloads', 'Workloads'], ['access', 'Access'], ['scan', 'Scanned'], ['manual', 'Placed by hand']];
const MP_MODES = { network: { label: 'Network', layers: ['network', 'manual'] }, flow: { label: 'Flow', layers: ['network', 'services', 'firewall', 'access'] }, workloads: { label: 'Workloads', layers: ['workloads', 'services'] }, storage: { label: 'Storage only', layers: ['storage'] },
                   security: { label: 'Security', layers: ['services', 'firewall', 'workloads', 'storage'], exposed: true }, custom: { label: 'Custom', layers: null } };
const MAP_LEVEL = { any: 'Any address', lan: 'Private networks', vpn: 'VPN only', blocked: 'Blocked', loopback: 'This machine only', unknown: 'Unknown' };
function _mapRouteSync(replace = false) {
  if (typeof routeSync === 'function') routeSync(replace);
  else if (typeof mgMapRouteSync === 'function') mgMapRouteSync(replace);
}
const SVGNS = 'http://www.w3.org/2000/svg';
const MP_TAG = { any: 'ANY', lan: 'LAN', vpn: 'VPN', blocked: 'BLOCKED', loopback: 'LOCAL', unknown: 'UNKNOWN' };
const MP_ROW = 24, MP_W = 330, MP_GAP = 44;
/* The look is Topology's (UX: one canvas language): a dot grid, a host as a dashed frame with a ruled heading, each thing in it a row with a kind
   tag at its left end, as a table row has there. The tag says the kind in letters; its colour only repeats the family. */
const MP_GRID = 20, MP_TAGW = 30;
const MP_KIND = { NIC: 'NIC', Bond: 'BOND', Bridge: 'BR', VLAN: 'VLAN', VPNInterface: 'VPN', VPNNetwork: 'VPN', Subnet: 'NET', DHCPScope: 'DHCP', Gateway: 'GW', Neighbour: 'DEV', Peer: 'PEER', Listener: 'PORT',
  FirewallPolicy: 'FW', ProxyRoute: 'RTE', Tunnel: 'TUN', AccessProxy: 'ACC', IdentityProvider: 'IDP', Container: 'CTR', VM: 'VM', Instance: 'INST', MountPoint: 'MNT', Filesystem: 'FS', StoragePool: 'POOL', Host: 'HOST', Platform: 'API' };
const MP_FAMILY = { NIC: 'net', Bond: 'net', Bridge: 'net', VLAN: 'net', VPNInterface: 'net', VPNNetwork: 'net', Subnet: 'net', DHCPScope: 'net', Gateway: 'net', Neighbour: 'net', Peer: 'net',
  Listener: 'svc', FirewallPolicy: 'svc', ProxyRoute: 'svc', Tunnel: 'svc', AccessProxy: 'svc', IdentityProvider: 'svc', Container: 'wl', VM: 'wl', Instance: 'wl', MountPoint: 'sto', Filesystem: 'sto', StoragePool: 'sto', Platform: 'wl' };
const MP_SHOWN = { changes: 20, cover: 20, warn: 10, compare: 30 };      // rows a list shows before it says "+N more"

/* A list that shows its first rows says how many it leaves out, and the same button shows the rest and hides them again (UX-13).
   Returns [] or [button], so a caller can spread it into its rows. */
function mapMore(key, total, shown, redraw) {
  if (total <= shown) return [];
  const open = !!MP.open[key];
  const b = button(open ? 'Show fewer' : `+${total - shown} more`, () => {
    MP.open[key] = !open;
    Promise.resolve(redraw()).then(() => document.querySelector(`#mapview [data-more="${key}"]`)?.focus());
  }, 'btn small');
  b.setAttribute('aria-expanded', String(open));
  b.dataset.more = key;
  return [b];
}

function sv(tag, attrs = {}, ...kids) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined) e.setAttribute(k, v);
  e.append(...kids);
  return e;
}

async function loadMap() {
  const fresh = latest('map');                      // a slow answer must not draw over, or replace the state of, the one asked for after it (UX-12)
  const box = $('#mapview');
  if (!box.firstChild) mapShell(box);
  $('#mpcanvas').replaceChildren(text('p', 'Loading…', 'muted small'));
  try {
    const qs = new URLSearchParams({ layers: [...MP.layers].join(',') || 'network' });
    if (MP.redact) qs.set('redact', '1');
    if (MP.at) qs.set('at', String(MP.at));
    const graph = await getJSON('/api/map?' + qs);
    if (!fresh()) return;
    MP.graph = graph;
    mapGhostApply();
    let coverage = null, notes = [];
    if (can('security.view')) { try { coverage = await getJSON('/api/map/coverage'); } catch { coverage = null; } }
    try { notes = (await getJSON('/api/map/annotations')).annotations; } catch { notes = []; }
    if (!fresh()) return;
    MP.coverage = coverage; MP.notes = notes;
    MP.sel = null;
    MP.fitted = false;
    mapDraw();
    mapDetail();
    mapChanges();
    mapCoverage();
  } catch (err) { if (fresh()) $('#mpcanvas').replaceChildren(text('p', err.message, 'st-failed')); }
}

/* what the URL says of the map (router.js): the preset, or the layers when none is, and the filter */
function mapRouteParams() {
  return { mode: MP.mode !== 'custom' ? MP.mode : '', layers: MP.mode === 'custom' ? [...MP.layers].join(',') : '', filter: MP.filter };
}

function mapSetMode(mode) {
  const m = MP_MODES[mode];
  MP.mode = mode;
  if (m.layers) MP.layers = new Set(m.layers);
  MP.exposed = !!m.exposed;
  $('#mapview').replaceChildren();
  MP.fitted = false;
  loadMap();
  _mapRouteSync();
}

function mapShell(box) {
  const bar = el('div', { class: 'mpbar' });
  // two groups that name the same things (Network, Workloads, Storage): a preset picks layers, and each says which it is
  bar.append(el('span', { class: 'mpcap' }, 'Look at'),
    el('div', { class: 'mpmodes', role: 'group', 'aria-label': 'What to look at' }, ...Object.entries(MP_MODES).map(([k, m]) => { const b = button(m.label, () => mapSetMode(k), 'btn small'); b.dataset.mode = k; b.setAttribute('aria-pressed', String(MP.mode === k)); return b; })));
  const layers = el('div', { class: 'mplayers', role: 'group', 'aria-label': 'Layers' }, el('span', { class: 'mpcap' }, 'Layers'));
  for (const [id, label] of MP_LAYERS) {
    const c = el('input', { type: 'checkbox' }); c.checked = MP.layers.has(id);
    c.addEventListener('change', () => {
      MP.mode = 'custom'; if (c.checked) MP.layers.add(id); else MP.layers.delete(id);
      bar.querySelectorAll('.mpmodes button').forEach((m) => m.setAttribute('aria-pressed', String(m.dataset.mode === 'custom')));   // the preset no longer describes what is drawn
      loadMap();
      _mapRouteSync();
    });
    layers.append(el('label', { class: 'small' }, c, ' ' + label));
  }
  bar.append(layers);
  const group = el('select', { 'aria-label': 'Group by' }, new Option('By host', 'host'), new Option('By subnet', 'subnet'), new Option('By runtime', 'runtime'));
  group.value = MP.group;
  group.addEventListener('change', () => { MP.group = group.value; MP.fitted = false; mapDraw(); });
  const layoutSel = el('select', { 'aria-label': 'Layout' }, new Option('Grid layout', 'grid'), new Option('Force layout', 'force'), new Option('Rack layout', 'rack'));
  layoutSel.value = MP.layout;
  layoutSel.addEventListener('change', () => { MP.layout = layoutSel.value; MP.fitted = false; mapDraw(); });
  const scope = el('select', { 'aria-label': 'Reachable from' }, new Option('From anywhere it can be', 'all'), new Option('Reachable from the LAN', 'lan'), new Option('Reachable over the VPN', 'vpn'), new Option('Reachable from any address', 'any'));
  scope.value = MP.scope;
  scope.addEventListener('change', () => { MP.scope = scope.value; MP.fitted = false; mapDraw(); });
  bar.append(group, layoutSel, scope);
  const search = el('input', { type: 'search', placeholder: 'Filter by name, address or port', 'aria-label': 'Filter the map', id: 'mpfilter' });
  search.value = MP.filter || '';           // the shell is rebuilt when the mode or a view changes: show what MP still holds
  search.addEventListener('input', () => { MP.filter = search.value.trim().toLowerCase(); mapDraw(); _mapRouteSync(true); });
  const exposed = el('input', { type: 'checkbox' }); exposed.checked = MP.exposed;
  exposed.addEventListener('change', () => { MP.exposed = exposed.checked; mapDraw(); });
  const redact = el('input', { type: 'checkbox' }); redact.checked = !!MP.redact;
  redact.addEventListener('change', () => { MP.redact = redact.checked; loadMap(); });
  const toggle = (key, label) => { const c = el('input', { type: 'checkbox' }); c.checked = !!MP[key]; c.addEventListener('change', () => { MP[key] = c.checked; MP.fitted = false; mapDraw(); }); return el('label', { class: 'small mpchip-tog' }, c, label); };
  const filters = el('div', { class: 'mpfilters' }, search, toggle('loopback', ' This-machine-only ports'), toggle('bridges', ' Container networks'), toggle('neighbours', ' Devices nearby'), el('label', { class: 'small mpchip-tog' }, exposed, ' Only what others can reach'), el('label', { class: 'small mpchip-tog' }, redact, ' Hide names and addresses'));
  bar.append(filters);
  const fmts = el('select', { 'aria-label': 'Export as' }, new Option('Export…', ''), ...['json', 'mermaid', 'dot', 'svg', 'drawio', 'canvas', 'netbox', 'grafana'].map((f) => new Option(f.toUpperCase(), f)), new Option('PNG, as drawn', 'png'), new Option('SVG, as drawn', 'drawn'), new Option('PDF: print this', 'pdf'));
  fmts.addEventListener('change', () => {
    const f = fmts.value; fmts.value = '';
    if (f === 'png') mapSavePng();
    else if (f === 'drawn') mapSaveSvg();
    else if (f === 'pdf') window.print();
    else if (f) location.href = `/api/map/export?format=${f}&layers=${[...MP.layers].join(',')}${MP.redact ? '&redact=1' : ''}`;
  });
  const sideToggle = button(MP.sideOpen ? 'Hide inspector' : 'Inspector', () => {
    MP.sideOpen = !MP.sideOpen;
    body.classList.toggle('side-collapsed', !MP.sideOpen);
    sideToggle.setAttribute('aria-pressed', String(MP.sideOpen));
    sideToggle.textContent = MP.sideOpen ? 'Hide inspector' : 'Inspector';
  }, 'btn small');
  sideToggle.setAttribute('aria-pressed', String(MP.sideOpen));
  bar.append(el('div', { class: 'mpend' }, fmts, button('Clear pins', () => { MP.positions = {}; mapDraw(); }, 'btn small'), sideToggle));
  const canvas = el('div', { id: 'mpcanvas', class: 'mpcanvas' });
  MP.cv = sfCanvas(canvas, { view: MP.view, min: 0.2, max: 3, step: 1.25, apply: mapPaint, ignore: '.mptools, .mplegend',      // canvas.js: pans and zooms as Topology does
    pannable: (t) => !!t.closest('svg') && !t.closest('[data-id], [data-frame]') });
  const side = el('aside', { class: 'mpside' },
    el('div', { id: 'mpdetail', class: 'mpcard' }),
    el('div', { id: 'mpchanges', class: 'mpcard' }),
    el('div', { id: 'mpreach', class: 'mpcard' }),
    el('div', { id: 'mpwhatif', class: 'mpcard' }),
    el('div', { id: 'mpcover', class: 'mpcard' }),
    el('div', { id: 'mpmanual', class: 'mpcard' }),
    el('div', { id: 'mpdesigns', class: 'mpcard' }),
    el('div', { id: 'mpviews', class: 'mpcard' }));
  const body = el('div', { class: `mpbody${MP.sideOpen ? '' : ' side-collapsed'}` }, canvas, side);
  box.append(bar, body);
  mapViews();
  mapReachPanel();
  mapWhatIfPanel();
  mapManualPanel();
  mapDesignsPanel();
}

function mapMatches(n) {
  if (!MP.filter) return true;
  return JSON.stringify([n.label, n.kind, n.host, n.props]).toLowerCase().includes(MP.filter);
}
function mapShown(n) {
  if (n.kind === 'Neighbour' && !MP.neighbours) return false;
  if (n.props.container_bridge && !MP.bridges) return false;
  if (n.kind === 'Listener' && n.props.exposure === 'loopback' && !MP.loopback) return false;
  if (!MP.exposed && MP.scope === 'all') return true;
  if (n.kind !== 'Listener') return n.kind === 'Host';
  // who can reach it from this scope. Unknown always counts: it might be
  return { all: ['any', 'lan', 'vpn', 'unknown'], lan: ['any', 'lan', 'unknown'], vpn: ['any', 'lan', 'vpn', 'unknown'], any: ['any', 'unknown'] }[MP.scope].includes(n.props.exposure);
}

// Frames in a grid, tallest first in each column's turn, and shared nodes in a band above them. Deterministic: the same graph draws the same.
function mapLayout(g) {
  const frames = new Map();
  const shared = [];
  const frameOf = (n) => {
    if (MP.group === 'runtime' && n.props.runtime) return `runtime: ${n.props.runtime}`;
    if (MP.group === 'subnet' && (n.props.addresses || [])[0]) return `subnet: ${mapSubnet(n.props.addresses[0])}`;
    return n.host;
  };
  for (const n of g.nodes) {
    if (!mapShown(n)) continue;
    if (n.host && n.kind !== 'Host') { const f = frameOf(n); if (!frames.has(f)) frames.set(f, []); frames.get(f).push(n); }
    else if (n.kind === 'Host') { if (!frames.has(n.label)) frames.set(n.label, []); }
    else shared.push(n);
  }
  const hosts = g.nodes.filter((n) => n.kind === 'Host');
  const rects = new Map();
  shared.sort((a, b) => (a.kind + a.label).localeCompare(b.kind + b.label));
  const perRow = Math.max(4, Math.ceil(Math.sqrt(shared.length * 3)));
  shared.forEach((n, i) => {
    const r = { x: 20 + (i % perRow) * 200, y: 20 + Math.floor(i / perRow) * 40, w: 184, h: 28, node: n };
    rects.set(n.id, r);
  });
  const top = shared.length ? 40 + Math.ceil(shared.length / perRow) * 40 : 20;
  const sortedFrames = [...frames].sort((a, b) => a[0].localeCompare(b[0]));
  const cols = MP.layout === 'rack' ? Math.max(1, sortedFrames.length) : Math.max(1, Math.min(4, Math.ceil(Math.sqrt(frames.size))));
  const heights = new Array(cols).fill(top);
  const out = [];
  const largeFleet = g.nodes.length > 250;
  const order = { NIC: 0, Bond: 0, Bridge: 0, VLAN: 0, VPNInterface: 0, DHCPScope: 0, FirewallPolicy: 1, Listener: 2, Container: 3, VM: 3, Instance: 3, StoragePool: 4, Filesystem: 4, MountPoint: 4, Symlink: 5 };
  // Force-directed host offsets: deterministic spring layout over host-to-host / shared edges
  const fpos = new Map();
  if (MP.layout === 'force' && sortedFrames.length > 1) {
    const k = Math.max(380, MP_W + MP_GAP * 2);
    sortedFrames.forEach(([h], i) => fpos.set(h, { x: Math.cos((2 * Math.PI * i) / sortedFrames.length) * k, y: top + Math.sin((2 * Math.PI * i) / sortedFrames.length) * k }));
    const nodeHost = new Map(g.nodes.map((n) => [n.id, n.host || (n.kind === 'Host' ? n.label : null)]));
    for (let it = 0; it < 28; it++) {
      for (let i = 0; i < sortedFrames.length; i++) for (let j = i + 1; j < sortedFrames.length; j++) {
        const a = fpos.get(sortedFrames[i][0]), b = fpos.get(sortedFrames[j][0]);
        let dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
        const rep = (k * k) / (d * 20);
        a.x -= (dx / d) * rep; a.y -= (dy / d) * rep; b.x += (dx / d) * rep; b.y += (dy / d) * rep;
      }
      for (const e of g.edges) {
        const ha = nodeHost.get(e.src), hb = nodeHost.get(e.dst);
        if (ha && hb && ha !== hb && fpos.has(ha) && fpos.has(hb)) {
          const a = fpos.get(ha), b = fpos.get(hb);
          a.x += (b.x - a.x) * 0.05; a.y += (b.y - a.y) * 0.05; b.x -= (b.x - a.x) * 0.05; b.y -= (b.y - a.y) * 0.05;
        }
      }
    }
    const minX = Math.min(...[...fpos.values()].map((p) => p.x)), minY = Math.min(...[...fpos.values()].map((p) => p.y));
    for (const p of fpos.values()) { p.x = Math.round(p.x - minX + 20); p.y = Math.round(p.y - minY + top); }
  }
  sortedFrames.forEach(([host, items], idx) => {
    const col = MP.layout === 'rack' ? idx % cols : heights.indexOf(Math.min(...heights));
    items.sort((a, b) => (order[a.kind] ?? 9) - (order[b.kind] ?? 9) || a.label.localeCompare(b.label));
    const x = fpos.has(host) ? fpos.get(host).x : 20 + col * (MP_W + MP_GAP);
    const y = fpos.has(host) ? fpos.get(host).y : heights[col];
    const hostNode = hosts.find((n) => n.label === host);
    const pin = MP.positions[`frame:${host}`];
    const shut = MP.collapsed.has(host) || (largeFleet && !MP.expanded.has(host));
    if (shut) MP.shutNow.add(host); else MP.shutNow.delete(host);       // what Enter or a double click does to it (mapToggleFrame)
    const fx = pin ? pin.x : x, fy = pin ? pin.y : y;
    const frame = { x: fx, y: fy, w: MP_W, h: shut ? 44 : 44 + items.length * MP_ROW + 8, host, node: hostNode, count: items.length, shut };
    // semantic zoom: far out, or shut by hand (or large-fleet auto-collapse), a host is one box, and lines to what is inside it go to the box
    if (!shut) items.forEach((n, i) => rects.set(n.id, { x: fx + 10, y: fy + 44 + i * MP_ROW, w: MP_W - 20, h: MP_ROW - 4, node: n, fh: host }));
    else items.forEach((n) => rects.set(n.id, { x: fx, y: fy, w: MP_W, h: 36, node: n, inside: true, fh: host }));
    if (hostNode) rects.set(hostNode.id, { x: fx, y: fy, w: MP_W, h: 36, node: hostNode, frame: true, fh: host });
    out.push(frame);
    heights[col] = (pin ? y : y + frame.h + MP_GAP);
  });
  for (const [id, p] of Object.entries(MP.positions)) {       // a pinned shared node stays where it was put
    const r = rects.get(id);
    if (r && !r.node.host) { r.x = p.x; r.y = p.y; }
  }
  return { frames: out, rects };
}

function mapClass(n) {
  const cls = ['mpnode', `k-${n.kind.toLowerCase()}`];
  if (MP_FAMILY[n.kind]) cls.push(`f-${MP_FAMILY[n.kind]}`);
  if (n.confidence === 'inferred') cls.push('inferred');
  if (n.confidence === 'manual') cls.push('confidence-manual');
  if (n.ghost) cls.push('ghost');
  if (n.gone) cls.push('gone');
  if (n.touched) cls.push('changed');
  if (MP.trace.has(n.id)) cls.push('trace');
  if ((MP.coverage?.coverage || []).some((c) => c.workload === n.label && c.host === n.host)) cls.push('unprotected');
  if (n.props.exposure) cls.push(`x-${n.props.exposure}`);
  if (n.props.placeholder) cls.push('placeholder');
  if ((n.props.findings || []).length) cls.push('flagged');
  return cls.join(' ');
}

function mapDraw() {
  const g = MP.graph;
  const canvas = $('#mpcanvas');
  if (!g) return;
  const unread = !g.nodes.some((n) => n.kind !== 'Host');
  if (!g.nodes.length || unread) {
    canvas.replaceChildren(text('p', g.nodes.length ? 'Nothing but hosts yet: network and workload readings come with the next scan of each host.' : 'No hosts yet.', 'muted'));
    return;
  }
  const { frames, rects } = mapLayout(g);
  MP.rects = rects;
  const root = sv('g', { id: 'mproot' });
  MP.frameEls = new Map(); MP.edgeEls = [];      // what a frame drag moves before it lets go (mapDragPaint)
  for (const f of frames) {
    const b = (f.node && f.node.props.security) || null;
    const t = [f.host];
    if (b) { if (b.holds) t.push(`🔒${b.holds}`); if (b.decoys) t.push(`🎯${b.decoys}`); if (b.quarantined) t.push(`⛔${b.quarantined}`); if (b.selinux) t.push(`SELinux ${b.selinux}`); }
    const countLabel = f.shut ? `${f.count} inside` : '';
    const dotCls = b && b.quarantined ? 'mpdot bad' : b && b.holds ? 'mpdot warn' : 'mpdot ok';
    const accentCls = b && b.quarantined ? 'mpaccent bad' : b && b.selinux ? 'mpaccent ok' : 'mpaccent';
    const accent = sv('path', { d: `M${f.x + 10} ${f.y + 1.5} H${f.x + f.w - 10}`, class: accentCls });
    const dot = sv('circle', { cx: f.x + 16, cy: f.y + 19, r: 4, class: dotCls });
    const bw = countLabel ? Math.max(58, countLabel.length * 6.5 + 14) : 0;
    const maxTitlePx = f.w - 36 - (bw ? bw + 12 : 0);
    const maxChars = Math.max(12, Math.floor(maxTitlePx / 7.4));
    let headText = t.join(' · ');
    if (headText.length > maxChars) headText = headText.slice(0, maxChars - 1) + '…';
    const head = sv('text', { x: f.x + 26, y: f.y + 23, class: 'mphost' }); head.textContent = headText;
    const kids = [sv('rect', { x: f.x, y: f.y, width: f.w, height: f.h, rx: 10, class: `mpframe${f.shut ? ' shut' : ''}` }), accent, dot, head];
    if (countLabel) {
      const bx = f.x + f.w - bw - 10, by = f.y + 10;
      kids.push(sv('rect', { x: bx, y: by, width: bw, height: 18, rx: 9, class: 'mpcntbox' }));
      const bt = sv('text', { x: bx + bw / 2, y: by + 12.5, class: 'mpcnttxt', 'text-anchor': 'middle' });
      bt.textContent = countLabel;
      kids.push(bt);
    }
    const box = sv('g', {}, ...kids);
    if (!f.shut && f.h > 40) box.append(sv('path', { d: `M${f.x} ${f.y + 36} H${f.x + f.w}`, class: 'mprule' }));
    MP.frameEls.set(f.host, [box]);
    root.append(box);
  }
  const edgeLayer = sv('g', { id: 'mpedges' });
  for (const e of g.edges) {
    const a = rects.get(e.src), b = rects.get(e.dst);
    if (!a || !b) continue;
    const conf = (e.props || {}).confidence;
    if (a.inside && b.inside && a.x === b.x && a.y === b.y) continue;
    const trace = MP.trace.has(e.src) && MP.trace.has(e.dst);
    const path = sv('path', { d: mapEdgeD(a, b), class: `mpedge${conf === 'inferred' || conf === 'manual' ? ' inferred' : ''}${e.ghost ? ' ghost' : ''}${trace ? ' trace' : ''}`, 'data-src': e.src, 'data-dst': e.dst });
    if (a.fh || b.fh) MP.edgeEls.push({ path, a, b });
    edgeLayer.append(path);
  }
  root.append(edgeLayer);
  /* Every node is a button a keyboard can reach (UX-17), in reading order: the shared band first, then each host's header followed by what is in its frame. */
  const ruleMatch = (n) => (MP.styleRules || []).find((r) => (!r.kind || r.kind === n.kind) && (!r.exposure || r.exposure === n.props.exposure) && (!r.match || String(n.label || '').toLowerCase().includes(String(r.match).toLowerCase())));
  const nodeEl = (r) => {
    const n = r.node;
    const rule = ruleMatch(n);
    const kind = (rule?.icon || MP_KIND[n.kind] || n.kind.slice(0, 4)).toUpperCase(), ty = r.y + (r.h - 13) / 2;
    // a path and not a rect: the outlines that say inferred, staged or changed are the row's, and stay off the tag
    const tagBox = sv('path', { d: `M${r.x + 8} ${ty} h${MP_TAGW - 4} a2 2 0 0 1 2 2 v9 a2 2 0 0 1 -2 2 h-${MP_TAGW - 4} a2 2 0 0 1 -2 -2 v-9 a2 2 0 0 1 2 -2 z`, class: 'mptk', 'aria-hidden': 'true' });
    const tagWord = sv('text', { x: r.x + 6 + MP_TAGW / 2, y: ty + 9.5, class: 'mptkt', 'text-anchor': 'middle', 'aria-hidden': 'true' });
    tagWord.textContent = kind;
    const label = sv('text', { x: r.x + MP_TAGW + 14, y: r.y + r.h / 2 + 4, class: 'mplabel' });
    label.textContent = mapText(n);
    const dim = !mapMatches(n);
    const tag = MP_TAG[n.props.exposure];          // the second cue beside the colour: who can reach it, in a word at the right end
    const word = tag ? sv('text', { x: r.x + r.w - 6, y: r.y + r.h / 2 + 4, class: 'mplabel mptag', 'text-anchor': 'end' }) : null;
    if (word) word.textContent = tag;
    const said = n.props.exposure ? `, ${MAP_LEVEL[n.props.exposure]}` : '';
    const box = sv('rect', { x: r.x, y: r.y, width: r.w, height: r.h, rx: 4 });
    if (rule?.color) box.style.stroke = rule.color;
    return sv('g', { class: mapClass(n) + (dim ? ' dim' : ''), 'data-id': n.id, tabindex: '0', role: 'button', 'aria-label': `${n.kind}: ${n.label}${said}` }, box, tagBox, tagWord, label, ...(word ? [word] : []));
  };
  const loose = [...rects.values()].filter((r) => !r.frame && !r.inside);
  const inFrame = (r, f) => r.x >= f.x && r.y >= f.y && r.x + r.w <= f.x + f.w + 1 && r.y + r.h <= f.y + f.h + 1;
  const byPlace = (a, b) => a.y - b.y || a.x - b.x;
  const groups = frames.map((f) => ({ f, mine: loose.filter((r) => inFrame(r, f)).sort(byPlace) }));
  const taken = new Set(groups.flatMap((x) => x.mine));
  for (const r of loose.filter((x) => !taken.has(x)).sort(byPlace)) root.append(nodeEl(r));
  for (const { f, mine } of groups) {
    const grp = sv('g', { class: 'mphostgroup', role: 'group', 'aria-label': f.host });
    grp.append(sv('rect', { x: f.x, y: f.y, width: f.w, height: 36, class: 'mphit', tabindex: '0', role: 'button', 'data-frame': f.host, ...(f.node ? { 'data-id': f.node.id } : {}),
      'aria-label': `${f.host}, ${f.shut ? 'closed' : 'open'}. Enter ${f.shut ? 'opens' : 'closes'} it, Space shows its details` }));
    for (const r of mine) grp.append(nodeEl(r));
    MP.frameEls.get(f.host).push(grp);
    root.append(grp);
  }
  for (const x of MP.notes) {
    const r = rects.get(x.target);
    if (r) { const t = sv('text', { x: r.x + r.w - 6, y: r.y - 2, class: 'mpnote', 'text-anchor': 'end' }); t.textContent = `✎ ${x.text.slice(0, 40)}`; root.append(t); }
  }
  const svg = sv('svg', { id: 'mpsvg', class: 'mpsvg', role: 'group', 'aria-label': `Infrastructure map, ${loose.length + frames.length} items` }, root);
  canvas.replaceChildren(svg, mapTools(), mapLegend());
  svg.addEventListener('dblclick', (ev) => { const f = ev.target.closest('[data-frame]'); if (f) { mapToggleFrame(f.dataset.frame); mapDraw(); } });
  svg.addEventListener('click', (ev) => { if (MP.cv.quiet() || Date.now() - (MP.quiet || 0) < 250) return; const t = ev.target.closest('[data-id]'); MP.sel = t ? t.dataset.id : null; mapDetail(); mapHighlight(MP.sel); });
  svg.addEventListener('keydown', (ev) => {      // the map's own keys, on the map: Enter on a node, Enter or Space on a host's header, as a click and a double click are
    if (!ev.ctrlKey && !ev.metaKey && !ev.altKey && MP_ZOOM_KEYS[ev.key]) { ev.preventDefault(); MP_ZOOM_KEYS[ev.key](); return; }      // + - 0 and F, as the buttons are
    if ((ev.key !== 'Enter' && ev.key !== ' ') || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const t = ev.target.closest?.('[data-id]'), f = ev.target.closest?.('[data-frame]');
    if (!t && !f) return;
    ev.preventDefault();
    if (t && (ev.key === 'Enter' ? !f : true)) { MP.sel = t.dataset.id; mapDetail(); mapHighlight(MP.sel); announce(`${t.getAttribute('aria-label')} selected: its details are in the panel beside the map`); }
    if (f && ev.key === 'Enter') {
      const h = f.dataset.frame;
      mapToggleFrame(h);
      mapDraw();
      document.querySelector(`#mpsvg [data-frame="${CSS.escape(h)}"]`)?.focus();
    }
  });
  svg.addEventListener('mouseover', (ev) => { const t = ev.target.closest('[data-id]'); if (t) mapHighlight(t.dataset.id); });
  svg.addEventListener('mouseout', () => mapHighlight(MP.sel));
  /* a host's heading drags the host: it follows the pointer with its lines, and is pinned where it is let go. The background pans (canvas.js) */
  svg.addEventListener('pointerdown', (ev) => {
    const f = ev.button === 0 && ev.target.closest('[data-frame]');
    if (!f) return;
    const fr = frames.find((x) => x.host === f.dataset.frame);
    MP.drag = { frame: fr.host, x: ev.clientX, y: ev.clientY, fx: fr.x, fy: fr.y, dx: 0, dy: 0, moved: false, id: ev.pointerId, req: 0 };
  });
  svg.addEventListener('pointermove', (ev) => {
    const d = MP.drag;
    if (!d || ev.pointerId !== d.id) return;
    if (!d.moved) {
      if (Math.abs(ev.clientX - d.x) + Math.abs(ev.clientY - d.y) < 4) return;
      d.moved = true; svg.setPointerCapture(d.id); svg.classList.add('moving');
    }
    d.dx = (ev.clientX - d.x) / MP.view.k; d.dy = (ev.clientY - d.y) / MP.view.k;
    if (!d.req) d.req = requestAnimationFrame(() => { d.req = 0; mapDragPaint(d); });
  });
  const drop = (ev) => {
    const d = MP.drag;
    if (!d || ev.pointerId !== d.id) return;
    MP.drag = null; cancelAnimationFrame(d.req); svg.classList.remove('moving');
    if (!d.moved) return;
    MP.quiet = Date.now();
    MP.positions[`frame:${d.frame}`] = { x: d.fx + d.dx, y: d.fy + d.dy };
    mapDraw();
  };
  svg.addEventListener('pointerup', drop);
  svg.addEventListener('pointercancel', drop);
  if (MP.fitted) MP.cv.apply(true); else { MP.fitted = true; mapFit(0.5); }
}

// Everything in view, but no smaller than `least`: past that, labels are gone, so it starts at the top instead.
function mapFit(least) {
  const root = $('#mproot'), svg = $('#mpsvg');
  if (!root) return;
  root.removeAttribute('transform');
  const b = root.getBBox();
  if (!MP.cv.fit({ x1: b.x, y1: b.y, x2: b.x + b.width, y2: b.y + b.height }, { least, most: 1, left: 12, top: 60, right: 12, bottom: 12, centre: false })) MP.cv.apply(true);
}

function mapEdgeD(a, b, da = null, db = null) {       // da, db: how far a frame being dragged has moved that end
  const ax = a.x + a.w / 2 + (da ? da.dx : 0), ay = a.y + a.h / 2 + (da ? da.dy : 0), bx = b.x + b.w / 2 + (db ? db.dx : 0), by = b.y + b.h / 2 + (db ? db.dy : 0);
  const my = (ay + by) / 2;
  return `M${ax} ${ay} C${ax} ${my} ${bx} ${my} ${bx} ${by}`;
}

function mapDragPaint(d) {
  const t = `translate(${d.dx} ${d.dy})`;
  for (const e of MP.frameEls.get(d.frame) || []) e.setAttribute('transform', t);
  for (const x of MP.edgeEls) {
    const ma = x.a.fh === d.frame, mb = x.b.fh === d.frame;
    if (ma !== mb) x.path.setAttribute('d', mapEdgeD(x.a, x.b, ma ? d : null, mb ? d : null));
    else if (ma) x.path.setAttribute('transform', t);
  }
}

function mapText(n) {
  const p = n.props;
  if (n.kind === 'Listener') return `${n.label} ${(p.process || []).join(',') || p.container || ''}`.slice(0, p.exposure ? 32 : 40);
  if (['NIC', 'Bond', 'Bridge', 'VLAN', 'VPNInterface'].includes(n.kind)) return `${n.label} ${(p.addresses || []).slice(0, 1).join('')}`.slice(0, 40);
  if (['Container', 'VM', 'Instance'].includes(n.kind)) return `${n.kind === 'VM' ? 'VM ' : ''}${n.label}${p.state && p.state !== 'running' ? ` (${p.state})` : ''}`.slice(0, 40);
  if (n.kind === 'FirewallPolicy') return `Firewall: ${n.label}`.slice(0, 40);
  return n.label.slice(0, 40);
}

function mapPaint(v) {               // once a frame at most: sfCanvas (canvas.js) calls it
  const r = $('#mproot');
  if (r) {
    r.setAttribute('transform', `translate(${v.x} ${v.y}) scale(${v.k})`);
    const c = $('#mpcanvas'), grid = MP_GRID * v.k * (v.k < 0.5 ? 4 : 1);      // the dot grid moves and scales with the map, coarser far out, as Topology's does
    c.style.backgroundSize = `${grid}px ${grid}px`; c.style.backgroundPosition = `${v.x}px ${v.y}px`;
    $('#mpsvg').classList.toggle('far', MP.view.k < 0.5);
    const z = $('#mpzoom'); if (z) z.textContent = `${Math.round(MP.view.k * 100)}%`;
    mapSemantic();
  }
}

function mapHighlight(id) {
  const svg = $('#mpsvg');
  if (!svg) return;
  svg.querySelectorAll('.mpedge').forEach((p) => { p.classList.toggle('on', !!id && (p.dataset.src === id || p.dataset.dst === id)); });
}

/* Zoom without a wheel: − and + about the middle of the canvas, the percentage resets to 100%, Fit puts everything on screen.
   The same four are the keys - + 0 and F while focus is on the map. */
function mapZoomTo(k, say = true) {
  if (!$('#mpsvg') || !MP.cv) return;
  MP.cv.zoomTo(k);
  if (say) announce(`Zoom ${Math.round(MP.view.k * 100)} percent`);
}
const MP_ZOOM_KEYS = { '+': () => mapZoomTo(MP.view.k * 1.25), '=': () => mapZoomTo(MP.view.k * 1.25), '-': () => mapZoomTo(MP.view.k / 1.25), 0: () => mapZoomTo(1), '0': () => mapZoomTo(1), f: () => { mapFit(0); announce('Fitted to the screen'); }, F: () => { mapFit(0); announce('Fitted to the screen'); } };

function mapTools() {
  const tool = (label, name, fn, id) => { const b = button(label, fn, 'btn ghost small'); b.setAttribute('aria-label', name); b.title = name; if (id) b.id = id; return b; };
  const pct = tool(`${Math.round(MP.view.k * 100)}%`, 'Reset the zoom to 100 percent (0)', () => mapZoomTo(1), 'mpzoom');
  return el('div', { class: 'mptools', role: 'toolbar', 'aria-label': 'Zoom the map' }, tool('−', 'Zoom out (−)', () => mapZoomTo(MP.view.k / 1.25)), pct, tool('+', 'Zoom in (+)', () => mapZoomTo(MP.view.k * 1.25)),
    tool('Fit', 'Fit the whole map on screen (F)', () => { mapFit(0); announce('Fitted to the screen'); }, 'mpfit'));
}

/* What the colours and the line styles mean, in words. Each style has a shape of its own as well as a colour, and the word at the
   right end of a port says who can reach it, so no meaning rests on colour alone. */
const MP_STYLES = [
  ['node', '', 'Read on a host'],
  ['node', 'inferred', 'Dashed outline or line: inferred, not confirmed'],
  ['node', 'confidence-manual', 'Long dashes: placed by hand'],
  ['node', 'ghost', 'Dotted outline: staged, not applied yet'],
  ['node', 'gone', 'Struck-through name: would be removed'],
  ['node', 'changed', 'Thick outline: would change'],
  ['node', 'unprotected', 'Thick outline: no hold or decoy covers it'],
  ['node', 'flagged', 'Outline with a finding to look at'],
  ['edge', 'ghost', 'Dotted line: staged link'],
  ['edge', 'trace', 'Thick line: the path you asked about'],
];
function mapLegend() {
  const swatch = ([kind, cls]) => {
    const shape = kind === 'node' ? sv('g', { class: `mpnode ${cls}` }, sv('rect', { x: 1, y: 1, width: 26, height: 12, rx: 3 })) : sv('path', { d: 'M1 7 H27', class: `mpedge ${cls}` });
    return sv('svg', { class: 'mpsw', width: 28, height: 14, 'aria-hidden': 'true', focusable: 'false' }, shape);
  };
  const l = el('details', { class: 'mplegend small', ...(MP.legendOpen ? { open: '' } : {}) }, el('summary', {}, 'Legend'),      // shut until asked for, as Topology's is: open, it covers a third of the map
    el('p', { class: 'muted' }, 'Who can reach a port, per configuration. The same word is at the right end of the port.'),
    el('div', { class: 'mpchips' }, ...Object.entries(MAP_LEVEL).map(([k, v]) => el('span', { class: `mpchip x-${k}` }, v))),
    el('ul', { class: 'mpstyles' }, ...MP_STYLES.map((x) => el('li', {}, swatch(x), ' ' + x[2]))),
    el('p', { class: 'muted' }, 'Per configuration: nothing here was probed.'));
  l.addEventListener('toggle', () => { MP.legendOpen = l.open; });
  return l;
}

function mapDetail() {
  const box = $('#mpdetail');
  if (!box || !MP.graph) return;
  const n = MP.graph.nodes.find((x) => x.id === MP.sel);
  if (!n) { box.replaceChildren(text('p', 'Select something to see what it is and how we know.', 'muted small')); return; }
  const rows = [text('h4', `${n.kind}: ${n.label}`)];
  rows.push(text('p', { certain: 'Read on the host.', confirmed: 'Confirmed across hosts.', inferred: 'Inferred, not confirmed.', manual: 'Placed by hand, not verified.' }[n.confidence] || '', 'muted small'));
  if (n.props.exposure) rows.push(text('p', `Who can reach it, per configuration: ${MAP_LEVEL[n.props.exposure]}`, n.props.exposure === 'any' ? 'st-failed' : ''));
  if (n.props.rule) rows.push(text('p', `Decided by: ${n.props.rule}`, 'small'));
  for (const w of n.props.why || []) rows.push(text('p', w, 'st-warn small'));
  for (const f of n.props.findings || []) rows.push(text('p', f, 'st-warn small'));
  for (const [k, v] of Object.entries(n.props)) {
    if (['exposure', 'rule', 'why', 'findings', 'security'].includes(k)) continue;
    rows.push(el('div', { class: 'small' }, el('span', { class: 'muted' }, k + ': '), el('span', { class: 'mono' }, typeof v === 'object' ? JSON.stringify(v) : String(v))));
  }
  if (n.props.security) rows.push(el('div', { class: 'small' }, el('span', { class: 'muted' }, 'security: '), el('span', { class: 'mono' }, JSON.stringify(n.props.security))));
  const links = MP.graph.edges.filter((e) => e.src === n.id || e.dst === n.id);
  if (links.length) {
    rows.push(text('h4', 'Why these lines exist'));
    for (const e of links) rows.push(text('p', `${e.rel}: ${((e.props || {}).evidence || {}).source || 'from the scan'}`, 'small'));
  }
  if (n.confidence === 'manual') rows.push(el('div', { class: 'row wrap' }, text('p', 'Placed by hand. A scan will never confirm or change this.', 'muted small'), can('map.edit') ? button('Remove', async () => { await api(`/api/map/manual/${n.props.manual_id}`, { method: 'DELETE' }); loadMap(); }, 'btn small') : ''));
  if (n.props.placeholder) rows.push(el('div', { class: 'stack' }, text('p', `Not managed by StorageForge. Seen as ${n.props.seen_as || 'a neighbour'}${n.props.vendor ? `, made by ${n.props.vendor}` : ''}.`, 'muted small'),
    can('keys.manage') ? button('Promote to host', async () => { const r = await (await postJSON(`/api/map/placeholders/${encodeURIComponent(n.id)}/promote`, {})).json(); box.append(text('p', r.message, 'st-ok small')); }, 'btn small') : ''));
  const notes = MP.notes.filter((x) => x.target === n.id);
  for (const x of notes) rows.push(el('div', { class: 'row wrap small' }, text('span', `Note: ${x.text}`), can('map.edit') ? button('Remove', async () => { await api(`/api/map/annotations/${x.id}`, { method: 'DELETE' }); loadMap(); }, 'btn small') : ''));
  if (can('map.edit') && !MP.redact) {
    const t = el('input', { type: 'text', placeholder: 'Add a note', 'aria-label': 'Add a note' });
    rows.push(el('div', { class: 'row small' }, t, button('Add', async () => { await postJSON('/api/map/annotations', { target: n.id, text: t.value }); loadMap(); }, 'btn small')));
  }
  if (!MP.at && !MP.redact) rows.push(...mapActions(n));
  if (!MP.redact && n.host && can('devices.view')) {
    const wbJump = (sec, q = '') => {
      if (typeof openWinBox === 'function' && typeof MG !== 'undefined') {
        MG.target = n.host;
        openWinBox(sec, true, q);
      } else {
        location.href = `/manage${sfFormatHash(['winbox', sec], { host: n.host, q })}`;
      }
    };
    const wbBtns = [];
    if (n.kind === 'Host') {
      wbBtns.push(button('WinBox: Firewall', () => wbJump('firewall'), 'btn small pri'));
      wbBtns.push(button('WinBox: Interfaces', () => wbJump('interfaces'), 'btn small'));
      wbBtns.push(button('WinBox: Routes', () => wbJump('routes'), 'btn small'));
    } else if (['NIC', 'Bridge', 'VLAN', 'Bond', 'VPNInterface'].includes(n.kind)) {
      wbBtns.push(button(`WinBox: ${n.label}`, () => wbJump('interfaces', n.props.name || n.label), 'btn small pri'));
      wbBtns.push(button('WinBox: Addresses', () => wbJump('addresses'), 'btn small'));
    } else if (n.kind === 'Listener') {
      wbBtns.push(button(`WinBox: Firewall (${n.props.port || n.label})`, () => wbJump('firewall', String(n.props.port || '')), 'btn small pri'));
    } else if (n.kind === 'FirewallPolicy') {
      wbBtns.push(button('WinBox: Firewall', () => wbJump('firewall'), 'btn small pri'));
    }
    if (wbBtns.length) rows.push(text('h4', 'Open in WinBox'), el('div', { class: 'row wrap small' }, ...wbBtns));
  }
  box.replaceChildren(...rows);
}

async function mapChanges() {
  const fresh = latest('mapchanges');
  const box = $('#mpchanges');
  try {
    const { changes } = await getJSON('/api/map/snapshots');
    if (!fresh()) return;
    const rows = [text('h4', 'Recent drift & diffs')];
    const real = changes.filter((c) => !c.first);
    if (changes.length) {
      const times = [...new Set(changes.map((c) => c.taken_at))].sort((a, b) => a - b);
      const slider = el('input', { type: 'range', class: 'mptime', min: '0', max: String(times.length), 'aria-label': 'Go back in time' }); slider.value = MP.at ? String(times.findIndex((t) => t >= MP.at)) : String(times.length);
      const when = text('span', MP.at ? fmtTime(MP.at) : 'Now', 'small mono');
      slider.addEventListener('input', () => { when.textContent = Number(slider.value) >= times.length ? 'Now' : fmtTime(times[Number(slider.value)]); });
      slider.addEventListener('change', () => { MP.at = Number(slider.value) >= times.length ? null : times[Number(slider.value)]; MP.fitted = true; loadMap(); });
      rows.push(el('div', { class: 'stack small mpchg-time' }, el('div', { class: 'row', style: 'justify-content:space-between' }, text('span', 'Timeline snapshot', 'muted'), when), slider));
    }
    if (!real.length) rows.push(text('p', 'Nothing since the first reading.', 'muted small'));
    for (const c of real.slice(0, MP.open.changes ? real.length : MP_SHOWN.changes)) {
      const short = (ids) => ids.map((i) => (MP.redact ? '…' : i.split(':').slice(2).join(':') || i)).join(', ');
      const hostLbl = MP.redact ? 'a host' : c.host;
      const badges = [];
      if (c.added.length) badges.push(el('span', { class: 'mpchg-b add' }, `+${c.added.length}`));
      if (c.removed.length) badges.push(el('span', { class: 'mpchg-b del' }, `-${c.removed.length}`));
      if (c.changed.length) badges.push(el('span', { class: 'mpchg-b mod' }, `~${c.changed.length}`));
      const fullText = [c.added.length ? `new ${short(c.added)}` : '', c.removed.length ? `gone ${short(c.removed)}` : '', c.changed.length ? `changed ${short(c.changed)}` : ''].filter(Boolean).join('; ');
      const sum = el('summary', { class: 'mpchg-sum' },
        el('span', { class: 'mpchg-host' }, hostLbl),
        el('span', { class: 'mpchg-badges' }, ...badges),
        el('span', { class: 'mpchg-at muted' }, fmtTime(c.taken_at)));
      rows.push(el('details', { class: 'mpchg-card' }, sum, text('p', `${hostLbl}, ${fmtTime(c.taken_at)}: ${fullText}`, 'small mpchg-detail mono')));
    }
    rows.push(...mapMore('changes', real.length, MP_SHOWN.changes, mapChanges));
    box.replaceChildren(...rows);
  } catch { box.replaceChildren(); }
}

async function mapViews() {
  const box = $('#mpviews');
  if (!box) return;
  try {
    const { views, default_view } = await getJSON('/api/map/views');
    if (!MP.defaultApplied && default_view && !location.hash.includes('layers=')) {
      MP.defaultApplied = true;
      const def = views.find((v) => v.name === default_view);
      if (def) {
        MP.layers = new Set(def.body.layers || [...MP.layers]);
        MP.filter = def.body.filter || '';
        MP.positions = def.body.positions || {};
        MP.mode = def.body.mode || 'custom';
        MP.group = def.body.group || 'host';
        MP.layout = def.body.layout || 'grid';
        MP.styleRules = def.body.style_rules || def.body.rules || [];
        MP.fitted = false;
        $('#mapview').replaceChildren();      // the first request went out with the old layers: draw again, with the controls to match
        loadMap();
        return;
      }
    }
    const rows = [text('h4', 'Saved views')];
    for (const v of views) {
      rows.push(el('div', { class: 'row small' }, button(v.name + (v.name === default_view ? ' ★' : ''), () => {
        MP.layers = new Set(v.body.layers || []); MP.filter = v.body.filter || ''; MP.positions = v.body.positions || {}; MP.mode = v.body.mode || 'custom'; MP.group = v.body.group || 'host';
        MP.layout = v.body.layout || 'grid'; MP.styleRules = v.body.style_rules || v.body.rules || [];
        const f = $('#mpfilter'); if (f) f.value = MP.filter;
        $('#mapview').replaceChildren(); loadMap();
      }, 'btn small'), can('map.edit') && v.mine ? button('Remove', async () => { await api(`/api/map/views/${v.id}`, { method: 'DELETE' }); mapViews(); }, 'btn small') : document.createTextNode('')));
    }
    if (can('map.edit')) {
      const name = el('input', { type: 'text', placeholder: 'Name this view', 'aria-label': 'View name' });
      const ruleKind = el('input', { type: 'text', placeholder: 'Kind (VM, Listener…)', 'aria-label': 'Style rule kind' });
      const ruleColor = el('input', { type: 'text', placeholder: 'Colour (#e67e22)', 'aria-label': 'Style rule colour' });
      const ruleIcon = el('input', { type: 'text', placeholder: 'Icon badge (2-4 ch)', 'aria-label': 'Style rule icon' });
      const shared = el('input', { type: 'checkbox' }), said = el('span', { class: 'small st-failed' });
      rows.push(el('div', { class: 'mpform small' }, ruleKind, ruleColor, ruleIcon, button('Add style rule', () => {
        if (!ruleKind.value.trim() && !ruleColor.value.trim()) return;
        MP.styleRules = [...(MP.styleRules || []), { kind: ruleKind.value.trim(), color: ruleColor.value.trim(), icon: ruleIcon.value.trim().slice(0, 4) }];
        ruleKind.value = ''; ruleColor.value = ''; ruleIcon.value = ''; mapDraw();
      }, 'btn small')));
      rows.push(el('div', { class: 'row small' }, name, el('label', { class: 'small' }, shared, ' Share with everyone'), button('Save', async () => {
        try {
          await postJSON('/api/map/views', { name: name.value, layers: [...MP.layers], filter: MP.filter, positions: MP.positions, mode: MP.mode, group: MP.group, layout: MP.layout, style_rules: MP.styleRules, shared: shared.checked });
          mapViews();
        } catch (err) { said.textContent = err.message; }
      }, 'btn small'), said));
      if (can('settings.manage')) {
        const defRole = el('select', { 'aria-label': 'Default for role' }, new Option('viewer', 'viewer'), new Option('operator', 'operator'), new Option('admin', 'admin'));
        const defView = el('input', { type: 'text', placeholder: 'Default view name', 'aria-label': 'Default view name' });
        rows.push(el('div', { class: 'row small' }, defRole, defView, button('Set role default', async () => {
          await api('/api/map/views/defaults', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ [defRole.value]: defView.value.trim() || null }) });
          mapViews();
        }, 'btn small')));
      }
    }
    box.replaceChildren(...rows);
  } catch { box.replaceChildren(); }
}

function mapSaveSvg() {
  const svg = $('#mpsvg');
  if (!svg) return;
  const copy = svg.cloneNode(true);
  copy.setAttribute('xmlns', SVGNS);
  const box = svg.getBBox();
  copy.setAttribute('viewBox', `${box.x - 10} ${box.y - 10} ${box.width + 20} ${box.height + 20}`);
  const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(copy)], { type: 'image/svg+xml' }));
  const a = el('a', { href: url, download: 'storageforge-map.svg' });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function mapSubnet(cidr) {
  const [ip, len] = cidr.split('/');
  if (ip.includes(':')) return cidr;
  const n = ip.split('.').map(Number), bits = Number(len) || 32;
  const v = n.reduce((a, b) => (a * 256) + b, 0), mask = bits ? Math.floor(v / 2 ** (32 - bits)) * 2 ** (32 - bits) : 0;
  return `${[24, 16, 8, 0].map((s) => Math.floor(mask / 2 ** s) % 256).join('.')}/${bits}`;
}

// Past a certain distance a frame's rows are noise, and a thousand of them are slow. Frames stay, rows go.
function mapSemantic() {
  const svg = $('#mpsvg');
  if (!svg) return;
  const far = MP.view.k < 0.3;
  if (svg.dataset.far === String(far)) return;
  svg.dataset.far = String(far);
  svg.querySelectorAll('.mpnode').forEach((g) => { g.style.display = far && !g.classList.contains('trace') ? 'none' : ''; });
  svg.querySelectorAll('.mpedge').forEach((p) => { p.style.display = far && !p.classList.contains('trace') ? 'none' : ''; });
}

function mapSavePng() {
  const svg = $('#mpsvg');
  if (!svg) return;
  const copy = svg.cloneNode(true), box = svg.getBBox(), scale = 2;
  copy.setAttribute('xmlns', SVGNS);
  copy.setAttribute('viewBox', `${box.x - 10} ${box.y - 10} ${box.width + 20} ${box.height + 20}`);
  copy.setAttribute('width', box.width + 20); copy.setAttribute('height', box.height + 20);
  copy.querySelector('#mproot').removeAttribute('transform');
  const style = document.createElementNS(SVGNS, 'style');
  style.textContent = '.mpframe{fill:#f4f5f7;stroke:#99a}.mpnode rect{fill:#fff;stroke:#556}.mpedge{fill:none;stroke:#889}.mplabel,.mphost{font:11px sans-serif;fill:#123}.mprule{stroke:#99a;stroke-dasharray:4 3}.mptk{fill:#fff;stroke:#99a}.mptkt{font:600 8px sans-serif;fill:#556}.mpnode.x-any rect{fill:#f3c6c6}.mpnode.x-lan rect{fill:#f3e2c6}.mpnode.inferred rect{stroke-dasharray:4 3}.mphit{fill:transparent}';
  copy.prepend(style);
  const img = new Image();
  img.onload = () => {
    const c = el('canvas', {}); c.width = (box.width + 20) * scale; c.height = (box.height + 20) * scale;
    const x = c.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height); x.scale(scale, scale); x.drawImage(img, 0, 0);
    c.toBlob((b) => { const a = el('a', { href: URL.createObjectURL(b), download: 'storageforge-map.png' }); a.click(); });
  };
  img.onerror = () => { $('#mpdetail').prepend(text('p', 'This browser would not draw the map as an image. The SVG export has the same picture.', 'st-failed small')); };
  // a data: address, because the page's CSP allows those for images, and not blob:
  img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(new XMLSerializer().serializeToString(copy))}`;
}

/* ── can A reach B? ───────────────────────────────────────────────── */
function mapReachPanel() {
  const box = $('#mpreach');
  if (!box || !can('security.view')) return;
  const from = el('input', { type: 'text', placeholder: 'From: a host or address', 'aria-label': 'From' }), to = el('input', { type: 'text', placeholder: 'To: a host, address or container', 'aria-label': 'To' }), port = el('input', { type: 'text', placeholder: 'Port', 'aria-label': 'Port' });
  const proto = el('select', { 'aria-label': 'Protocol' }, new Option('tcp', 'tcp'), new Option('udp', 'udp')), out = el('div', { class: 'stack small' });
  box.append(text('h4', 'Can A reach B?'), el('div', { class: 'mpform' }, from, to, el('div', { class: 'row' }, port, proto), button('Work it out', async () => {
    try {
      const r = await getJSON('/api/map/reach?' + new URLSearchParams({ from: from.value.trim(), to: to.value.trim(), port: port.value.trim(), proto: proto.value }));
      MP.trace = new Set([`host:${r.from_host}`, `host:${r.to_host}`]);
      mapDraw();
      out.replaceChildren(text('p', { allowed: 'Allowed', blocked: 'Blocked', unknown: 'Not known' }[r.verdict], r.verdict === 'blocked' ? 'st-failed' : r.verdict === 'allowed' ? 'st-ok' : 'st-warn'),
        r.decided_by ? text('p', `Decided by: ${r.decided_by}`) : '', ...r.hops.map((h) => text('p', `${h.at}: ${h.what}${h.rule ? ` (${h.rule})` : ''}`, 'muted')), ...r.blind_spots.map((b) => text('p', `Out of sight: ${b}`, 'st-warn')), text('p', r.caveat, 'muted'));
    } catch (err) { out.replaceChildren(text('p', err.message, 'st-failed')); }
  }, 'btn small')), out);
}

/* ── staging from the map, and what it would do ───────────────────── */
MP.draft = [];
sfUnsaved({ id: 'map-steps', label: 'the steps staged on the map', kept: true, dirty: () => MP.draft.length > 0 });      // and they are kept in this browser as they are staged

function mapActions(n) {
  const host = n.host || (n.kind === 'Host' ? n.label : null);
  if (!host || n.ghost || !can('plans.edit')) return [];
  const say = (label, type, params) => button(label, () => { MP.draft.push({ type, host, params }); mapWhatIf(); }, 'btn small');
  const acts = [];
  if (n.kind === 'Listener') {
    const [port, proto] = n.label.split('/');
    acts.push(say('Block it from everyone', 'fw-rule', { action: 'deny', proto, port, hook: n.props.container ? 'forward' : 'input', rollback: port === '22' ? '10' : '' }));
    acts.push(say('Restrict to loopback (127.0.0.1)', 'fw-rule', { action: 'allow', proto, port, source: '127.0.0.1/32', hook: n.props.container ? 'forward' : 'input' }));
    const src = el('input', { type: 'text', placeholder: '10.0.20.0/24', 'aria-label': 'Allow from' });
    acts.push(el('div', { class: 'row small' }, src, button('Allow only from', () => { MP.draft.push({ type: 'fw-rule', host, params: { action: 'allow', proto, port, source: src.value.trim(), hook: n.props.container ? 'forward' : 'input' } }, { type: 'fw-rule', host, params: { action: 'deny', proto, port, hook: n.props.container ? 'forward' : 'input' } }); mapWhatIf(); }, 'btn small')));
    const site = el('input', { type: 'text', placeholder: 'app.lab.example', 'aria-label': 'Reverse proxy site' });
    acts.push(el('div', { class: 'row small' }, site, button('Put behind Caddy proxy', () => { MP.draft.push({ type: 'caddy-route', host, params: { site: site.value.trim(), port: Number(port), state: 'present' } }); mapWhatIf(); }, 'btn small')));
  }
  if (['NIC', 'Bridge', 'Bond'].includes(n.kind)) {
    const mtu = el('input', { type: 'text', placeholder: '9000', 'aria-label': 'MTU' }), vid = el('input', { type: 'text', placeholder: 'VLAN id', 'aria-label': 'VLAN id' });
    acts.push(el('div', { class: 'row small' }, mtu, button('Set MTU', () => { MP.draft.push({ type: 'net-mtu', host, params: { iface: n.label, mtu: mtu.value.trim(), rollback: '10' } }); mapWhatIf(); }, 'btn small')), el('div', { class: 'row small' }, vid, button('Add a VLAN', () => { MP.draft.push({ type: 'net-vlan', host, params: { parent: n.label, vlan_id: vid.value.trim() } }); mapWhatIf(); }, 'btn small')));
  }
  if (['Container', 'VM', 'Instance'].includes(n.kind) && n.props.runtime && n.props.runtime !== 'proxmox') {
    for (const a of ['start', 'stop', 'restart', 'snapshot']) acts.push(say(a[0].toUpperCase() + a.slice(1), 'workload-action', { runtime: n.props.runtime, name: n.label, action: a }));
    acts.push(say('Remove (keeps its data)', 'workload-remove', { runtime: n.props.runtime, name: n.label }));
    if (n.kind === 'VM') {
      const vc = el('input', { type: 'number', placeholder: 'vCPUs', 'aria-label': 'vCPUs' }), mem = el('input', { type: 'number', placeholder: 'RAM MiB', 'aria-label': 'Memory MiB' });
      const destHost = el('input', { type: 'text', placeholder: 'Target host', 'aria-label': 'Move VM to host' }), destDir = el('input', { type: 'text', placeholder: '/var/lib/libvirt/images', 'aria-label': 'Destination folder' });
      acts.push(el('div', { class: 'row small' }, vc, mem, button('Resize VM', () => { MP.draft.push({ type: 'vm-edit', host, params: { name: n.label, vcpus: vc.value.trim() || undefined, memory_mib: mem.value.trim() || undefined } }); mapWhatIf(); }, 'btn small')));
      acts.push(el('div', { class: 'mpform small' }, destHost, destDir, button('Move / clone VM', () => { MP.draft.push({ type: 'vm-send', host, params: { name: n.label, dest_host: destHost.value.trim(), dest: destDir.value.trim() || '/var/lib/libvirt/images', live: true } }); mapWhatIf(); }, 'btn small')));
    }
  }
  if (n.kind === 'VPNNetwork') {
    const key = el('input', { type: 'text', placeholder: 'public key', 'aria-label': 'Peer key' }), ips = el('input', { type: 'text', placeholder: '10.8.0.2/32', 'aria-label': 'Allowed' });
    acts.push(el('div', { class: 'mpform small' }, key, ips, button('Add a peer', () => { MP.draft.push({ type: 'wg-peer', host, params: { iface: n.label, pubkey: key.value.trim(), allowed: ips.value.trim() } }); mapWhatIf(); }, 'btn small')));
  }
  if (n.kind === 'Peer' && n.props.public_key) {
    const iface = n.id.split(':')[2];
    acts.push(say('Revoke this peer', 'wg-peer', { iface, pubkey: n.props.public_key, allowed: (n.props.allowed_ips || []).join(',') || '0.0.0.0/32', state: 'absent' }));
    acts.push(say('Rotate interface key', 'wg-rotate', { iface, phase: 'prepare' }));
  }
  if (n.kind === 'Host') {
    const name = el('input', { type: 'text', placeholder: 'name', 'aria-label': 'Container name' }), image = el('input', { type: 'text', placeholder: 'image:tag', 'aria-label': 'Image' }), pub = el('input', { type: 'text', placeholder: '127.0.0.1:8080:80', 'aria-label': 'Publish' });
    const br = el('input', { type: 'text', placeholder: 'br0', 'aria-label': 'Bridge' }), cidr = el('input', { type: 'text', placeholder: '10.0.5.1/24', 'aria-label': 'Address' });
    acts.push(el('div', { class: 'mpform small' }, name, image, pub, button('Run a container here', () => { MP.draft.push({ type: 'container', host, params: { runtime: n.props.runtimes?.[0] || 'docker', name: name.value.trim(), image: image.value.trim(), publish: pub.value.trim() } }); mapWhatIf(); }, 'btn small')),
      el('div', { class: 'mpform small' }, br, cidr, button('Create a bridge', () => { MP.draft.push({ type: 'net-bridge', host, params: { name: br.value.trim(), address: cidr.value.trim() } }); mapWhatIf(); }, 'btn small')));
    if (typeof openTask === 'function') {
      acts.push(el('div', { class: 'row wrap small' },
        button('Deploy a stack…', () => openTask('stack', host, { runtime: 'docker' }), 'btn small'),
        button('Create LXC…', () => openTask('lxc', host, {}), 'btn small'),
        button('Install catalog tool…', () => openTask('tool-install', host, {}), 'btn small'),
        button('Create a VM…', () => openTask('vm-create', host, {}), 'btn small')));
    } else if (typeof WL !== 'undefined' && typeof WL.onNew === 'function') {
      acts.push(el('div', { class: 'row wrap small' },
        button('+ New workload…', () => WL.onNew({ host }), 'btn small pri')));
    }
  }
  if (n.kind === 'FirewallPolicy') {
    const port = el('input', { type: 'text', placeholder: 'port', 'aria-label': 'Port' }), src = el('input', { type: 'text', placeholder: 'from', 'aria-label': 'From' });
    acts.push(el('div', { class: 'mpform small' }, port, src, el('div', { class: 'row' }, button('Allow', () => { MP.draft.push({ type: 'fw-rule', host, params: { action: 'allow', proto: 'tcp', port: port.value.trim(), source: src.value.trim() } }); mapWhatIf(); }, 'btn small'), button('Deny', () => { MP.draft.push({ type: 'fw-rule', host, params: { action: 'deny', proto: 'tcp', port: port.value.trim(), source: src.value.trim() } }); mapWhatIf(); }, 'btn small'))));
  }
  return acts.length ? [text('h4', 'Stage a step'), ...acts] : [];
}

function mapWhatIfPanel() {
  if (!MP.restored) { MP.restored = true; if (!MP.draft.length) MP.draft = sfRecall('sf.map.draft', [], ME?.username); }       // what was staged before a reload or an ended session
  mapWhatIf();
}

function mapGhostApply() {
  const g = MP.graph, res = MP.ghost;
  if (!g) return;
  g.nodes = g.nodes.filter((n) => !n.ghost).map((n) => { delete n.gone; delete n.touched; return n; });
  g.edges = g.edges.filter((e) => !e.ghost);
  if (!res) return;
  for (const n of res.ghost.add) g.nodes.push({ ...n, ghost: true, layer: 'staged', confidence: 'certain' });
  for (const e of res.ghost.edges) g.edges.push({ ...e, ghost: true, props: {} });
  for (const r of res.ghost.remove) { const n = g.nodes.find((x) => x.id === r.id); if (n) n.gone = true; }
  for (const c of res.ghost.changed) { const n = g.nodes.find((x) => x.id === c.id); if (n) n.touched = true; }
}

async function mapWhatIf() {
  sfStash('sf.map.draft', MP.draft, ME?.username);       // every change to the staged steps comes through here
  const box = $('#mpwhatif');
  if (!box) return;
  if (!MP.draft.length) { MP.ghost = null; box.replaceChildren(); mapGhostApply(); if ($('#mpsvg')) mapDraw(); return; }
  try {
    const res = await (await postJSON('/api/map/whatif', { tasks: MP.draft })).json();
    MP.ghost = res;
    mapGhostApply();
    mapDraw();
    const plan = el('input', { type: 'text', 'aria-label': 'Plan name', placeholder: 'From the map' });
    // the answer in sentences first, worst first, each starting with its own severity word; the table-ish lines are the Details (UX-27)
    const said = res.sentences || [];
    const words = el('div', { class: 'mpsay', role: 'group', 'aria-label': 'What this would do, in words', tabindex: '0' },
      sfMoreList(said, (s) => el('li', { class: `mpsay-${s.level}` }, s.text), { limit: 8, label: 'sentences', tag: 'ul', className: 'mpsay-list' }));
    const details = el('details', { class: 'mpdetails' }, el('summary', {}, 'Details'),
      ...res.exposure.flatMap((h) => h.changes.map((c) => text('p', `${h.host} ${c.port}/${c.proto}: ${MAP_LEVEL[c.before] || 'nothing'} to ${MAP_LEVEL[c.after] || 'nothing'}${c.rule ? `, by ${c.rule}` : ''}`, c.wider ? 'st-warn small' : 'small'))),
      ...res.conflicts.map((c) => text('p', `${c.level === 'crit' ? 'Stops the change' : 'Warning'}: ${c.text}`, 'small')),
      ...res.not_modelled.map((b) => text('p', `Not shown: ${b}`, 'muted small')), text('p', res.caveat, 'muted small'));
    details.open = !!MP.detailsOpen;
    details.addEventListener('toggle', () => { MP.detailsOpen = details.open; });
    const worst = said.some((s) => s.level === 'crit') ? 'serious' : said.some((s) => s.level === 'warn') ? 'careful' : 'fine';
    box.replaceChildren(text('h4', 'What this would do'), ...MP.draft.map((t, i) => el('div', { class: 'row small' }, text('span', `${t.host}: ${t.type}`), ...(res.steps?.[i] ? [text('span', res.steps[i], 'muted')] : []), button('✕', () => { MP.draft.splice(i, 1); mapWhatIf(); }, 'btn small'))),
      words, details,
      el('div', { class: 'row small' }, plan, button('Stage in Changes', async () => {
        const r = await (await postJSON('/api/map/stage', { plan: plan.value.trim() || 'From the map', tasks: MP.draft })).json();
        MP.draft = []; mapWhatIf();
        box.replaceChildren(text('p', `In plan #${r.plan_id}: ${r.tasks} step(s). The Report on the host comes next, in Changes.`, 'st-ok small'), button('Open Changes', () => { showTab('changes'); }, 'btn small'));
      }, res.blocked ? 'btn small danger' : 'btn small pri'), button('Forget it', () => { MP.draft = []; mapWhatIf(); }, 'btn small')));
    announce(`What this would do: ${said.length} ${said.length === 1 ? 'point' : 'points'}, the worst is ${worst}. ${said[0]?.text || ''}`);
  } catch (err) {
    box.replaceChildren(text('p', err.body?.error || err.message, 'st-failed small'), button('Forget it', () => { MP.draft = []; mapWhatIf(); }, 'btn small'));
  }
}

/* ── placed by hand ───────────────────────────────────────────────── */
function mapManualPanel() {
  const box = $('#mpmanual');
  if (!box || !can('map.edit')) return;
  const kind = el('select', { 'aria-label': 'Kind' }, ...['Switch', 'Router', 'Modem', 'AccessPoint', 'Firewall', 'IoT', 'Server', 'Other'].map((k) => new Option(k, k))), label = el('input', { type: 'text', placeholder: 'Label', 'aria-label': 'Label' }), to = el('input', { type: 'text', placeholder: 'Links to: host:nas-01', 'aria-label': 'Links to' }), url = el('input', { type: 'text', placeholder: 'https://… (optional)', 'aria-label': 'Link' }), out = el('div', {});
  box.append(text('h4', 'Place something by hand'), text('p', 'Gear StorageForge has no access to. It stays marked as placed by hand.', 'muted small'), el('div', { class: 'mpform' }, kind, label, url, to, button('Place it', async () => {
    try { await postJSON('/api/map/manual', { kind: kind.value, label: label.value.trim(), url: url.value.trim(), links: to.value.trim() ? [{ to: to.value.trim() }] : [] }); label.value = ''; loadMap(); } catch (err) { out.replaceChildren(text('p', err.body?.error || err.message, 'st-failed small')); }
  }, 'btn small')), out);
}

/* ── design mode ──────────────────────────────────────────────────── */
async function mapDesignsPanel() {
  const box = $('#mpdesigns');
  if (!box) return;
  try {
    const { designs } = await getJSON('/api/map/designs');
    const name = el('input', { type: 'text', placeholder: 'Name', 'aria-label': 'Design name' }), doc = el('textarea', { rows: '6', class: 'mono small', spellcheck: 'false', 'aria-label': 'Design', placeholder: '{"hosts": [{"name": "nas-01", "networks": [], "workloads": [], "firewall": []}]}' }), out = el('div', { class: 'stack small' });
    const rows = designs.map((d) => el('div', { class: 'stack small' }, text('b', d.name), el('div', { class: 'row wrap' },
      button('Edit', async () => { const f = await getJSON(`/api/map/designs/${d.id}`); name.value = f.name; doc.value = JSON.stringify(f.doc, null, 1); }, 'btn small'),
      button('Compare', async () => {
        const c = await getJSON(`/api/map/designs/${d.id}/compare`);
        const row = (x, f) => text('p', `${x.host}: ${x.kind} ${x.what}${f ? f(x) : ''}`, 'muted small');
        const line = (head, items, f) => {         // the heading counts them all, so the cut says so and the button shows the rest (UX-13)
          if (!items.length) return [];
          const rest = items.slice(MP_SHOWN.compare);
          const more = rest.length ? [button(`+${rest.length} more`, (ev) => { const rows = rest.map((x) => row(x, f)); rows[0].tabIndex = -1; ev.currentTarget.replaceWith(...rows); rows[0].focus(); }, 'btn small')] : [];
          return [text('p', `${head}: ${items.length}`, 'small'), ...items.slice(0, MP_SHOWN.compare).map((x) => row(x, f)), ...more];
        };
        const stageDiffBtn = can('plans.edit') && c.different.length ? button('Stage what differs', async () => {
          const replaces = c.different.filter((x) => x.kind === 'container' && x.want !== 'running');
          const confirm = {};
          if (replaces.length) {
            const f = await formDialog({
              title: 'Confirm container replacement',
              body: 'Replacing a container stops and removes it before starting the designed image. Type each container name to confirm.',
              fields: replaces.map((x) => ({ name: `${x.host}:${x.what}`, label: `${x.host}: ${x.what} (${x.have} → ${x.want})`, required: true })),
              confirm: 'Stage plan',
            });
            if (!f) return;
            Object.assign(confirm, f);
          }
          try {
            const r = await (await postJSON(`/api/map/designs/${d.id}/stage?what=different`, { confirm })).json();
            out.append(text('p', r.plan_id ? `In plan #${r.plan_id}: ${r.tasks} step(s).` : (r.message || 'Nothing to stage.'), 'st-ok small'));
          } catch (err) {
            out.append(text('p', err.body?.error || err.message, 'st-failed small'));
          }
        }, 'btn small') : '';
        out.replaceChildren(text('h4', `${d.name} against what was read`), ...line('Missing', c.missing), ...line('Different', c.different, (x) => `: wanted ${x.want}, is ${x.have}`), ...line('Not in the design', c.extra), ...line('Not read, so not known', c.unknown, (x) => `: ${x.why}`), text('p', `In place: ${c.there.length}`, 'st-ok small'),
          can('plans.edit') && c.missing.length ? button('Stage what is missing', async () => { const r = await (await postJSON(`/api/map/designs/${d.id}/stage`, {})).json(); out.append(text('p', `In plan #${r.plan_id}: ${r.tasks} step(s).`, 'st-ok small')); }, 'btn small pri') : '',
          stageDiffBtn);
      }, 'btn small'),
      ...['bash', 'ansible', 'terraform', 'puppet'].map((t) => el('a', { class: 'btn small', href: `/api/map/designs/${d.id}/export?target=${t}` }, t)),
      can('plans.edit') ? button('Remove', async () => { await api(`/api/map/designs/${d.id}`, { method: 'DELETE' }); mapDesignsPanel(); }, 'btn small') : '')));
    box.replaceChildren(text('h4', 'Designs'), text('p', 'What should be there, compared with what scans found. Exports go one way: nothing is read back from a script.', 'muted small'), ...rows,
      can('plans.edit') ? el('div', { class: 'mpform' }, name, doc, button('Save design', async () => { try { await postJSON('/api/map/designs', { name: name.value.trim(), doc: JSON.parse(doc.value) }); mapDesignsPanel(); } catch (err) { out.replaceChildren(text('p', err.body?.error || err.message, 'st-failed small')); } }, 'btn small')) : '', out);
  } catch { box.replaceChildren(); }
}

/* ── what security adds to the map ────────────────────────────────── */
function mapCoverage() {
  const box = $('#mpcover');
  if (!box) return;
  const c = MP.coverage;
  if (!c || (!c.coverage.length && !c.warnings.length)) { box.replaceChildren(); return; }
  const cov = c.coverage.slice(0, MP.open.cover ? c.coverage.length : MP_SHOWN.cover);
  const warn = c.warnings.slice(0, MP.open.warn ? c.warnings.length : MP_SHOWN.warn);
  box.replaceChildren(text('h4', 'Not covered'), ...cov.map((x) => text('p', `${x.host}: ${x.workload} on ${x.mount}: ${x.hold ? '' : 'no hold'}${!x.hold && !x.decoy ? ', ' : ''}${x.decoy ? '' : 'no decoy'}`, 'st-warn small')),
    ...mapMore('cover', c.coverage.length, MP_SHOWN.cover, mapCoverage),
    ...warn.map((w) => text('p', `An armed sentinel could cut off ${w.address}, ${w.why.join(', ')}. Put it on the exempt list.`, 'st-failed small')),
    ...mapMore('warn', c.warnings.length, MP_SHOWN.warn, mapCoverage));
}

/* deep links: /#view=map&layers=network,firewall&host=gw-01&from=a&to=b&port=445 */
function mapTakeLink(q) {
  if (q.get('layers')) MP.layers = new Set(q.get('layers').split(','));
  if (MP_MODES[q.get('mode')]) mapSetMode(q.get('mode'));
  if (q.get('filter')) MP.filter = q.get('filter');
}
