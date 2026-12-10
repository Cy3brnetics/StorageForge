'use strict';
/* Topology: how routers, switches, access points and the hosts behind them are cabled, from what the devices report (LLDP, CDP, MNDP,
   spanning tree, OSPF, ARP) and what you add by hand. Drawn in tiers from the gateway down, each card under its way up; drag cards where
   they describe your network best and the drawing is kept for everyone. Everything is SVG with colours resolved at draw time, so the
   export is the map as shown. Data from /api/netmap; loaded after manage.js. DOM APIs only, never innerHTML. */

const TP = {
  data: null, sel: null, hover: null, view: { x: 40, y: 30, k: 1 }, pos: {}, auto: {}, drag: null, pan: null, connect: null, focus: null, hops: 1,
  fitted: false, dirty: new Set(), saveTimer: null, side: null, svg: null, root: null, stage: null,
  opt: { cards: 'detailed', links: 'curved', layout: 'td', ports: 'bond', clients: true, hosts: false },
};
const TP_SVG = 'http://www.w3.org/2000/svg';
const TP_TYPES = { router: 'Router', switch: 'Switch', ap: 'Access point', firewall: 'Firewall', server: 'Server', internet: 'Internet / WAN', modem: 'ISP modem / ONT', nas: 'NAS', printer: 'Printer',
  camera: 'Camera / NVR', phone: 'Phone', computer: 'Computer', other: 'Other', unknown: 'Not read yet' };
const TP_OWN = ['internet', 'modem', 'firewall', 'router', 'switch', 'ap', 'server', 'nas', 'printer', 'camera', 'phone', 'computer', 'other'];
const TP_GLYPH = { router: '⇄', switch: '▦', ap: '◉', firewall: '▣', server: '▤', internet: '◍', modem: '⌂', nas: '▥', printer: '⎙', camera: '◎', phone: '☏', computer: '▭', other: '◇', unknown: '?' };
const TP_KIND_LABEL = { cable: 'Cable (LLDP / CDP / MNDP)', logical: 'Seen over VLAN, bridge or bond only', tunnel: 'Over a tunnel', segment: 'Shared segment (CDP / MNDP)', ospf: 'OSPF adjacency',
  seen: 'Seen in ARP, port not known', hand: 'Drawn by hand', stp: 'Proved by spanning tree' };
const TP_PREF = 'sf.topology.display';

function tpS(tag, attrs = {}, ...kids) {
  const n = document.createElementNS(TP_SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null && v !== false) n.setAttribute(k, String(v));
  for (const k of kids) if (k != null) n.append(typeof k === 'string' ? document.createTextNode(k) : k);
  return n;
}

function tpColors() {
  const cs = getComputedStyle(TP.stage || document.documentElement);      // the page's tokens live on its shell, not the root
  const v = (name, dflt) => (cs.getPropertyValue(name).trim() || dflt);
  return { bg: v('--bg', '#0d1017'), panel: v('--panel', '#141923'), line: v('--line-2', '#33405a'), text: v('--text', '#e2e8f2'), muted: v('--muted', '#93a0b6'), ok: v('--ok', '#3fd28a'),
    warn: v('--warn', '#f2ba3e'), bad: v('--bad', '#ff6b72'), pri: v('--pri', v('--accent', '#6ea8ff')), hand: '#a78bfa', ospf: '#2dd4bf', seg: v('--warn', '#f2ba3e'), mono: v('--mono', 'monospace') };
}

function tpLoadPrefs() {
  try { Object.assign(TP.opt, JSON.parse(localStorage.getItem(TP_PREF) || '{}')); } catch { /* defaults */ }
}
function tpSavePrefs() { try { localStorage.setItem(TP_PREF, JSON.stringify(TP.opt)); } catch { /* this browser only */ } }

// ── port names, as short as two fit under a switch ─────────────────
function tpPort(raw) {
  if (!raw) return '';
  if (TP.opt.ports === 'full') return raw;
  if (TP.opt.ports === 'off') return '';
  const parts = String(raw).split('/');
  const cisco = /^(GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|FastEthernet|Port-channel|Ethernet)/i;
  if (cisco.test(raw)) {
    return raw.replace(/^GigabitEthernet/i, 'Gi').replace(/^TenGigabitEthernet/i, 'Te').replace(/^TwentyFiveGigE/i, 'Twe').replace(/^FortyGigabitEthernet/i, 'Fo')
      .replace(/^HundredGigE/i, 'Hu').replace(/^FastEthernet/i, 'Fa').replace(/^Port-channel/i, 'Po').replace(/^Ethernet/i, 'Eth');
  }
  const short = (p) => p.replace(/^ether(\d+)$/, 'e$1').replace(/^sfp-sfpplus(\d+)$/, 'sfp$1').replace(/^qsfpplus(\d+)-(\d+)$/, 'q$1-$2').replace(/^combo(\d+)$/, 'c$1');
  const bondy = (p) => /^(bond|Po|lag|ae|team)/i.test(p);
  let port = parts[parts.length - 1], bond = null;
  if (parts.length === 3) bond = parts[1];
  else if (parts.length === 2 && bondy(parts[0])) bond = parts[0];
  return TP.opt.ports === 'bond' && bond ? `${bond}·${short(port)}` : short(port);
}

// ── which nodes are in view ────────────────────────────────────────
function tpVisible() {
  const d = TP.data;
  let nodes = d.nodes.filter((n) => TP.opt.hosts || n.kind !== 'host' || n.linked);
  if (TP.focus && d.nodes.some((n) => n.id === TP.focus)) {
    const adj = new Map();
    for (const e of d.edges) { (adj.get(e.a) || adj.set(e.a, []).get(e.a)).push(e.b); (adj.get(e.b) || adj.set(e.b, []).get(e.b)).push(e.a); }
    const seen = new Map([[TP.focus, 0]]);
    const q = [TP.focus];
    while (q.length) {
      const cur = q.shift();
      if (seen.get(cur) >= TP.hops) continue;
      for (const nx of adj.get(cur) || []) if (!seen.has(nx)) { seen.set(nx, seen.get(cur) + 1); q.push(nx); }
    }
    nodes = nodes.filter((n) => seen.has(n.id));
  }
  const ids = new Set(nodes.map((n) => n.id));
  return { nodes, edges: d.edges.filter((e) => ids.has(e.a) && ids.has(e.b)), ids };
}

// ── layout: tiers from the top down, each card under its way up ─────
function tpSize() { return TP.opt.cards === 'compact' ? { w: 118, h: 74 } : { w: 214, h: 68 }; }

function tpLayout(nodes) {
  const { w, h } = tpSize();
  const lr = TP.opt.layout === 'lr';
  const along = lr ? h : w, gapA = lr ? 26 : 30, step = lr ? w + 90 : h + 96;
  const ids = new Set(nodes.map((n) => n.id));
  const kids = new Map();
  const roots = [];
  for (const n of nodes) {
    if (n.depth == null) continue;
    if (n.up && ids.has(n.up)) (kids.get(n.up) || kids.set(n.up, []).get(n.up)).push(n);
    else roots.push(n);
  }
  const order = (a, b) => (a.kind !== 'device') - (b.kind !== 'device') || String(a.name).localeCompare(String(b.name));
  const MAXROW = 7;
  const out = {};
  // a subtree's extent along the sibling axis, and how deep it goes
  function measure(n, seen) {
    if (seen.has(n.id)) return { span: along, depth: 1, rows: [] };
    seen.add(n.id);
    const cs = (kids.get(n.id) || []).sort(order);
    if (!cs.length) return { span: along, depth: 1, rows: [] };
    const leaves = cs.every((c) => !(kids.get(c.id) || []).length);
    if (leaves && cs.length > 3) {             // end devices: a compact grid
      const cols = Math.min(cs.length, Math.max(3, Math.ceil(Math.sqrt(cs.length * 2))));
      const rowsN = Math.ceil(cs.length / cols);
      return { span: Math.max(along, cols * (along + gapA) - gapA), depth: 1 + rowsN, grid: { cols, list: cs } };
    }
    const subs = cs.map((c) => ({ c, m: measure(c, seen) }));
    const rows = [];
    for (let i = 0; i < subs.length; i += MAXROW) rows.push(subs.slice(i, i + MAXROW));      // a wide family wraps onto even rows
    const span = Math.max(along, ...rows.map((r) => r.reduce((a, s) => a + s.m.span, 0) + gapA * (r.length - 1)));
    const depth = 1 + rows.reduce((a, r) => a + Math.max(...r.map((s) => s.m.depth)), 0);
    return { span, depth, rows };
  }
  function place(n, m, a0, d0) {
    out[n.id] = lr ? { x: d0, y: a0 + m.span / 2 - along / 2 } : { x: a0 + m.span / 2 - along / 2, y: d0 };
    if (m.grid) {
      const { cols, list } = m.grid;
      const gw = cols * (along + gapA) - gapA;
      list.forEach((c, i) => {
        const a = a0 + (m.span - gw) / 2 + (i % cols) * (along + gapA), dd = d0 + step * (1 + Math.floor(i / cols));
        out[c.id] = lr ? { x: dd, y: a } : { x: a, y: dd };
      });
      return;
    }
    let d = d0 + step;
    for (const row of m.rows || []) {
      const rw = row.reduce((acc, s) => acc + s.m.span, 0) + gapA * (row.length - 1);
      let a = a0 + (m.span - rw) / 2;
      for (const s of row) { place(s.c, s.m, a, d); a += s.m.span + gapA; }
      d += step * Math.max(...row.map((s) => s.m.depth));
    }
  }
  const seen = new Set();
  const parts = roots.sort((a, b) => (b.top ? 1 : 0) - (a.top ? 1 : 0) || order(a, b)).map((r) => ({ r, m: measure(r, seen) }));
  // separate parts, packed like text so the whole stays roughly the window's shape
  const WRAP = Math.max(1400, (TP.stage?.clientWidth || 1200) * 1.4);
  let a = 0, d = 0, rowDepth = 0;
  for (const p of parts) {
    if (a > 0 && a + p.m.span > WRAP) { a = 0; d += rowDepth * step + step / 2; rowDepth = 0; }
    place(p.r, p.m, a, d);
    a += p.m.span + gapA * 3;
    rowDepth = Math.max(rowDepth, p.m.depth);
  }
  // the unconnected: a grid of their own, below everything
  const loose = nodes.filter((n) => !out[n.id]).sort(order);
  if (loose.length) {
    d += (rowDepth + 0.6) * step;
    const cols = Math.max(4, Math.floor(WRAP / (along + gapA)));
    loose.forEach((n, i) => {
      const aa = (i % cols) * (along + gapA), dd = d + Math.floor(i / cols) * step;
      out[n.id] = lr ? { x: dd, y: aa } : { x: aa, y: dd };
    });
  }
  return out;
}

function tpAt(id) { return TP.pos[id] || TP.auto[id] || { x: 0, y: 0 }; }

// ── drawing ─────────────────────────────────────────────────────────
function tpEdgeStyle(e, C) {
  const st = { stroke: C.line, width: 1.6, dash: null, opacity: 1 };
  if (e.kind === 'logical') { st.width = 1.2; st.dash = '2 3'; }
  if (e.kind === 'tunnel') { st.dash = '1 4'; st.width = 2; st.stroke = C.pri; }
  if (e.kind === 'segment') { st.dash = '6 4'; st.stroke = C.seg; }
  if (e.kind === 'hand') { st.dash = '7 4'; st.stroke = C.hand; }
  if (e.kind === 'ospf') { st.stroke = C.ospf; st.dash = '1 4'; st.width = 2; }
  if (e.kind === 'seen') { st.dash = '3 5'; st.opacity = 0.7; st.width = 1.2; }
  if (e.a_role === 'root-port' || e.b_role === 'root-port') st.stroke = e.color || C.pri;
  if (e.color) st.stroke = e.color;
  if (e.status === 'blocked' || e.status === 'down') { st.stroke = C.bad; st.dash = '6 4'; }
  return st;
}

// Where an edge leaves and enters a card: the facing sides, each link at its own point along the side.
function tpAnchors(vis) {
  const { w, h } = tpSize();
  const lr = TP.opt.layout === 'lr';
  const sides = new Map();
  const ends = new Map();
  for (const e of vis.edges) {
    const A = tpAt(e.a), B = tpAt(e.b);
    let sa, sb;
    const dx = B.x - A.x, dy = B.y - A.y;
    if (!lr) {
      if (Math.abs(dy) > h * 0.6) { sa = dy > 0 ? 'b' : 't'; sb = dy > 0 ? 't' : 'b'; } else { sa = dx > 0 ? 'r' : 'l'; sb = dx > 0 ? 'l' : 'r'; }
    } else if (Math.abs(dx) > w * 0.6) { sa = dx > 0 ? 'r' : 'l'; sb = dx > 0 ? 'l' : 'r'; } else { sa = dy > 0 ? 'b' : 't'; sb = dy > 0 ? 't' : 'b'; }
    ends.set(e.id, { sa, sb });
    for (const [id, side, other] of [[e.a, sa, B], [e.b, sb, A]]) {
      const key = `${id}|${side}`;
      (sides.get(key) || sides.set(key, []).get(key)).push({ e: e.id, o: side === 't' || side === 'b' ? other.x : other.y });
    }
  }
  const point = new Map();
  for (const [key, list] of sides) {
    const [id, side] = key.split('|');
    list.sort((p, q) => p.o - q.o);
    const P = tpAt(id);
    list.forEach((p, i) => {
      const f = (i + 1) / (list.length + 1);
      const at = side === 't' ? { x: P.x + w * f, y: P.y } : side === 'b' ? { x: P.x + w * f, y: P.y + h } : side === 'l' ? { x: P.x, y: P.y + h * f } : { x: P.x + w, y: P.y + h * f };
      point.set(`${p.e}|${id}|${side}`, at);
    });
  }
  return (e) => {
    const s = ends.get(e.id);
    return { p: point.get(`${e.id}|${e.a}|${s.sa}`), q: point.get(`${e.id}|${e.b}|${s.sb}`), sa: s.sa, sb: s.sb };
  };
}

function tpPath(p, q, sa, sb) {
  if (TP.opt.links === 'straight') return `M${p.x} ${p.y} L${q.x} ${q.y}`;
  const d = Math.max(30, Math.hypot(q.x - p.x, q.y - p.y) * 0.4);
  const off = (s, pt) => (s === 'b' ? { x: pt.x, y: pt.y + d } : s === 't' ? { x: pt.x, y: pt.y - d } : s === 'r' ? { x: pt.x + d, y: pt.y } : { x: pt.x - d, y: pt.y });
  const c1 = off(sa, p), c2 = off(sb, q);
  return `M${p.x} ${p.y} C${c1.x} ${c1.y} ${c2.x} ${c2.y} ${q.x} ${q.y}`;
}

function tpDraw() {
  if (!TP.data || !TP.root) return;
  const C = tpColors();
  const vis = tpVisible();
  TP.auto = tpLayout(vis.nodes);
  const { w, h } = tpSize();
  const g = TP.root;
  g.replaceChildren();
  const edgesG = tpS('g', { class: 'tp-edges' }), labelsG = tpS('g', { class: 'tp-labels' }), nodesG = tpS('g', { class: 'tp-nodes' });
  g.append(edgesG, nodesG, labelsG);
  const anchor = tpAnchors(vis);
  const lit = TP.hover ? new Set(vis.edges.filter((e) => e.a === TP.hover || e.b === TP.hover).flatMap((e) => [e.id, e.a, e.b])) : null;
  for (const e of vis.edges) {
    const { p, q, sa, sb } = anchor(e);
    if (!p || !q) continue;
    const st = tpEdgeStyle(e, C);
    const d = tpPath(p, q, sa, sb);
    const faded = lit && !lit.has(e.id);
    const path = tpS('path', { d, fill: 'none', stroke: st.stroke, 'stroke-width': TP.sel === e.id ? st.width + 1.6 : st.width, 'stroke-dasharray': st.dash, opacity: faded ? 0.15 : st.opacity, 'stroke-linecap': 'round' });
    const hit = tpS('path', { d, fill: 'none', stroke: 'transparent', 'stroke-width': 12, class: 'tp-hit', tabindex: 0, role: 'button', 'aria-label': tpEdgeText(e) });
    hit.append(tpS('title', {}, tpEdgeText(e)));
    hit.addEventListener('click', (ev) => { ev.stopPropagation(); TP.sel = e.id; tpDraw(); tpSide(); });
    hit.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { TP.sel = e.id; tpDraw(); tpSide(); } });
    edgesG.append(path, hit);
    if (faded) continue;
    // port names near each end, and +N for what folded into it
    const tmp = path;
    const L = (() => { try { return tmp.getTotalLength(); } catch { return 0; } })();
    const at = (f) => { try { return tmp.getPointAtLength(L * f); } catch { return { x: p.x + (q.x - p.x) * f, y: p.y + (q.y - p.y) * f }; } };
    const lab = (text, pt, cls) => {
      if (!text) return;
      const t = tpS('text', { x: pt.x, y: pt.y + 3.5, 'text-anchor': 'middle', 'font-size': 10.5, 'font-family': C.mono, fill: cls === 'bad' ? C.bad : C.muted });
      t.textContent = text;
      const bw = text.length * 6.2 + 8;
      labelsG.append(tpS('rect', { x: pt.x - bw / 2, y: pt.y - 7, width: bw, height: 14, rx: 3, fill: C.bg, opacity: 0.92 }), t);
    };
    if (L > 70) {
      lab(tpPort(e.a_port), at(Math.min(0.22, 34 / L + 0.04)));
      lab(tpPort(e.b_port), at(Math.max(0.78, 1 - 34 / L - 0.04)));
    }
    const mid = at(0.5);
    const tags = [];
    if (e.extra?.length) tags.push(`+${e.extra.length}`);
    if (e.label) tags.push(e.label);
    if (e.status === 'down') tags.push('down');
    if (e.status === 'blocked') tags.push('blocked');
    if (tags.length && L > 40) lab(tags.join(' · '), mid, e.status === 'down' || e.status === 'blocked' ? 'bad' : '');
  }
  for (const n of vis.nodes) nodesG.append(tpCard(n, C, w, h, lit));
  if (!TP.fitted) { tpFit(); TP.fitted = true; }
  tpApplyView();
}

function tpEdgeText(e) {
  const name = (id) => TP.data.nodes.find((n) => n.id === id)?.name || id;
  const ports = (p) => (p ? ` ${p}` : '');
  return `${name(e.a)}${ports(e.a_port)} ↔ ${name(e.b)}${ports(e.b_port)} · ${TP_KIND_LABEL[e.kind] || e.kind}${e.protos?.length ? ` (${e.protos.join(', ')})` : ''}${e.status !== 'up' ? ` · ${e.status}` : ''}`;
}

function tpCard(n, C, w, h, lit) {
  const at = tpAt(n.id);
  const compact = TP.opt.cards === 'compact';
  const managed = n.kind === 'device' || n.kind === 'host';
  const status = { up: C.ok, down: C.bad, stale: C.warn }[n.status] || C.muted;
  const sel = TP.sel === n.id, conn = TP.connect === n.id;
  const g = tpS('g', { transform: `translate(${at.x} ${at.y})`, 'data-id': n.id, tabindex: 0, role: 'button', 'aria-label': `${n.name}, ${TP_TYPES[n.type] || n.type}${n.status !== 'unknown' ? `, ${n.status}` : ''}`, class: 'tp-card', opacity: lit && !lit.has(n.id) ? 0.25 : 1 });
  const border = conn ? C.hand : sel ? C.pri : n.chips?.includes('stp root') ? C.warn : managed ? (n.status === 'down' ? C.bad : C.line) : C.line;
  g.append(tpS('rect', { width: w, height: h, rx: 8, fill: C.panel, stroke: border, 'stroke-width': sel || conn ? 2.4 : 1.4, 'stroke-dasharray': managed || n.kind === 'own' ? null : '5 4' }));
  const glyph = TP_GLYPH[n.type] || '◇';
  if (compact) {
    g.append(tpS('text', { x: w / 2, y: 26, 'text-anchor': 'middle', 'font-size': 22, fill: C.text }, glyph));
    if (managed) g.append(tpS('circle', { cx: w / 2 + 16, cy: 12, r: 4.5, fill: status }));
    g.append(tpS('text', { x: w / 2, y: 46, 'text-anchor': 'middle', 'font-size': 11.5, 'font-weight': 600, fill: C.text }, tpClip(n.name, 17)));
    g.append(tpS('text', { x: w / 2, y: 61, 'text-anchor': 'middle', 'font-size': 10, fill: C.muted, 'font-family': C.mono }, tpClip(n.address || '', 18)));
  } else {
    g.append(tpS('text', { x: 12, y: 22, 'font-size': 14, fill: C.text }, glyph));
    if (managed) g.append(tpS('circle', { cx: 33, cy: 17.5, r: 4.5, fill: status }));
    g.append(tpS('text', { x: managed ? 44 : 32, y: 22, 'font-size': 12.5, 'font-weight': 600, fill: C.text }, tpClip(n.name, managed ? 21 : 23)));
    if (n.chips?.includes('stp root')) g.append(tpS('text', { x: w - 12, y: 22, 'text-anchor': 'end', 'font-size': 13, fill: C.warn }, '★'));
    g.append(tpS('text', { x: 12, y: 40, 'font-size': 11, fill: C.muted, 'font-family': C.mono }, tpClip(n.address || (n.kind === 'segment' ? `${n.members?.length || 0} devices` : ''), 30)));
    const sub = n.kind === 'segment' ? 'Unmanaged L2 switch / hub' : [n.model || (n.kind === 'external' ? 'not managed' : TP_TYPES[n.type] || ''), n.version].filter(Boolean).join(' · ');
    g.append(tpS('text', { x: 12, y: 57, 'font-size': 10.5, fill: C.muted }, tpClip(sub, 34)));
  }
  g.append(tpS('title', {}, [n.name, TP_TYPES[n.type], n.address, n.model, n.version, n.description, ...(n.chips || [])].filter(Boolean).join('\n')));
  // role chips above, and the clients chip below
  const chips = (n.chips || []).filter((c) => c !== 'stp root' || compact);
  if (chips.length) {
    let x = 0;
    for (const c of chips.slice(0, 3)) {
      const cw = c.length * 6 + 12;
      g.append(tpS('rect', { x, y: -17, width: cw, height: 14, rx: 7, fill: C.bg, stroke: c === 'gateway' ? C.pri : C.line }), tpS('text', { x: x + cw / 2, y: -7, 'text-anchor': 'middle', 'font-size': 9.5, fill: C.muted }, c));
      x += cw + 4;
    }
  }
  if (TP.opt.clients && n.clients?.total) {
    const text = `${n.clients.total} client${n.clients.total === 1 ? '' : 's'}${n.clients.wifi ? ` · ${n.clients.wifi} Wi-Fi` : ''}`;
    const cw = text.length * 6 + 14;
    const chip = tpS('g', { class: 'tp-chip', transform: `translate(${(w - cw) / 2} ${h + 5})` }, tpS('rect', { width: cw, height: 16, rx: 8, fill: C.bg, stroke: C.pri }), tpS('text', { x: cw / 2, y: 11.5, 'text-anchor': 'middle', 'font-size': 10, fill: C.pri }, text));
    chip.addEventListener('pointerdown', (ev) => ev.stopPropagation());
    chip.addEventListener('click', (ev) => { ev.stopPropagation(); TP.sel = n.id; TP.side = 'clients'; tpDraw(); tpSide(); });
    g.append(chip);
  }
  g.addEventListener('pointerdown', (ev) => tpDragStart(ev, n.id));
  g.addEventListener('pointerenter', () => { if (!TP.drag && !TP.pan && TP.hover !== n.id) { TP.hover = n.id; tpDraw(); } });
  g.addEventListener('pointerleave', () => { if (TP.hover === n.id && !TP.drag) { TP.hover = null; tpDraw(); } });
  g.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') tpPick(n.id); });
  return g;
}

function tpClip(s, n) { s = String(s || ''); return s.length > n ? `${s.slice(0, n - 1)}…` : s; }

function tpOpen(n) {
  if (n.kind === 'device') { MG.device = n.name; setView('devices'); } else if (n.kind === 'host') location.href = `/#host=${encodeURIComponent(n.name)}`;
}

// ── pan, zoom, drag ─────────────────────────────────────────────────
function tpApplyView() { if (TP.root) TP.root.setAttribute('transform', `translate(${TP.view.x} ${TP.view.y}) scale(${TP.view.k})`); }

function tpPoint(ev) {
  const r = TP.svg.getBoundingClientRect();
  return { x: (ev.clientX - r.left - TP.view.x) / TP.view.k, y: (ev.clientY - r.top - TP.view.y) / TP.view.k };
}

function tpFit() {
  const vis = tpVisible();
  if (!vis.nodes.length || !TP.svg) return;
  const { w, h } = tpSize();
  const xs = vis.nodes.map((n) => tpAt(n.id).x), ys = vis.nodes.map((n) => tpAt(n.id).y);
  const minX = Math.min(...xs) - 30, minY = Math.min(...ys) - 40, maxX = Math.max(...xs) + w + 30, maxY = Math.max(...ys) + h + 40;
  const r = TP.svg.getBoundingClientRect();
  const k = Math.max(0.2, Math.min(1.4, Math.min(r.width / (maxX - minX), r.height / (maxY - minY))));
  TP.view = { k, x: (r.width - (maxX - minX) * k) / 2 - minX * k, y: Math.max(10, (r.height - (maxY - minY) * k) / 2) - minY * k };
  tpApplyView();
}

function tpZoom(f, cx, cy) {
  const r = TP.svg.getBoundingClientRect();
  cx = cx ?? r.width / 2; cy = cy ?? r.height / 2;
  const k = Math.max(0.15, Math.min(3, TP.view.k * f));
  TP.view.x = cx - ((cx - TP.view.x) * k) / TP.view.k;
  TP.view.y = cy - ((cy - TP.view.y) * k) / TP.view.k;
  TP.view.k = k;
  tpApplyView();
}

function tpDragStart(ev, id) {
  if (ev.button !== 0) return;
  ev.stopPropagation();
  const p = tpPoint(ev), at = tpAt(id);
  TP.drag = { id, dx: p.x - at.x, dy: p.y - at.y, moved: false, sx: ev.clientX, sy: ev.clientY };
  TP.svg.setPointerCapture?.(ev.pointerId);
}

function tpPointerMove(ev) {
  if (TP.drag) {
    if (!TP.drag.moved && Math.hypot(ev.clientX - TP.drag.sx, ev.clientY - TP.drag.sy) < 4) return;
    TP.drag.moved = true;
    const p = tpPoint(ev);
    TP.pos[TP.drag.id] = { x: Math.round((p.x - TP.drag.dx) / 10) * 10, y: Math.round((p.y - TP.drag.dy) / 10) * 10 };
    TP.dirty.add(TP.drag.id);
    tpDraw();
  } else if (TP.pan) {
    TP.view.x = TP.pan.vx + ev.clientX - TP.pan.sx;
    TP.view.y = TP.pan.vy + ev.clientY - TP.pan.sy;
    tpApplyView();
  }
}

function tpPointerUp() {
  if (TP.drag) {
    const { id, moved } = TP.drag;
    TP.drag = null;
    if (moved) tpQueueSave();
    else tpPick(id);
  }
  if (TP.pan) { TP.stage?.classList.remove('panning'); TP.pan = null; }
}

// A card is redrawn when picked, so a double click is two picks of the same card in quick succession
function tpPick(id) {
  if (TP.connect && TP.connect !== id) { tpConnectTo(id); return; }
  const now = Date.now();
  if (TP.lastPick?.id === id && now - TP.lastPick.at < 420) { TP.lastPick = null; const n = TP.data.nodes.find((x) => x.id === id); if (n) tpOpen(n); return; }
  TP.lastPick = { id, at: now };
  TP.sel = id; TP.side = null; tpDraw(); tpSide();
}

// Moving a card is kept for everyone, once the moving stops. A viewer moves cards to look around, and nothing is saved.
function tpQueueSave() {
  if (!can('devices.manage')) return;
  clearTimeout(TP.saveTimer);
  TP.saveTimer = setTimeout(async () => {
    const positions = {};
    for (const id of TP.dirty) positions[id] = TP.pos[id] || null;
    TP.dirty.clear();
    try { await call('/api/netmap/layout', 'PUT', { positions }); } catch (err) { tpNote(err.message, 'bad'); }
  }, 600);
}

function tpNote(text, cls = 'muted') { const n = document.getElementById('tp-note'); if (n) { n.textContent = text; n.className = `small ${cls}`; } }

// ── the side panel: what is selected, and what can be done with it ──
function tpSide() {
  const box = document.getElementById('tp-side');
  if (!box) return;
  const d = TP.data;
  const n = d.nodes.find((x) => x.id === TP.sel);
  const e = !n && d.edges.find((x) => x.id === TP.sel);
  const manage = can('devices.manage');
  const close = btn('×', () => { TP.sel = null; tpDraw(); tpSide(); }, 'sm');
  if (!n && !e) {
    box.replaceChildren(el('p', { class: 'small muted' }, 'Select a card or a link. Double-click a device to open it. Drag cards to arrange them',
      manage ? '; the arrangement is kept for everyone.' : '; yours is not saved.'), tpAddNodeForm());
    return;
  }
  if (e) {
    const name = (id) => d.nodes.find((x) => x.id === id)?.name || id;
    const rows = [['From', `${name(e.a)} ${e.a_port || ''}`], ['To', `${name(e.b)} ${e.b_port || ''}`], ['Kind', TP_KIND_LABEL[e.kind] || e.kind], ['Heard by', (e.protos || []).join(', ')],
      ['Status', e.status], e.a_role || e.b_role ? ['Spanning tree', [e.a_role, e.b_role].filter(Boolean).join(' / ')] : null, e.label ? ['Label', e.label] : null].filter(Boolean);
    const kids = [el('div', { class: 'mg-row tp-side-hd' }, el('b', {}, 'Link'), close), el('dl', { class: 'tp-dl' }, ...rows.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]))];
    if (e.extra?.length) kids.push(el('details', {}, el('summary', { class: 'small' }, `Also seen over ${e.extra.length} more`), el('ul', { class: 'small mono' }, ...e.extra.map((x) => el('li', {}, x)))));
    if (manage) {
      const color = el('input', { type: 'color', value: e.color || '#6ea8ff', 'aria-label': 'Link colour' });
      kids.push(el('div', { class: 'mg-row' }, el('label', { class: 'fld' }, 'Colour', color),
        btn('Set', async () => { await call('/api/netmap/layout', 'PUT', { colors: { [e.id]: color.value } }); tpLoad(); }, 'sm'),
        e.color ? btn('Default', async () => { await call('/api/netmap/layout', 'PUT', { colors: { [e.id]: null } }); tpLoad(); }, 'sm') : null));
      if (e.kind === 'hand') {
        const ap = el('input', { value: e.a_port || '', placeholder: 'port', 'aria-label': `Port at ${name(e.a)}`, size: 10 });
        const bp = el('input', { value: e.b_port || '', placeholder: 'port', 'aria-label': `Port at ${name(e.b)}`, size: 10 });
        const lb = el('input', { value: e.label || '', placeholder: 'trunk, WAN…', 'aria-label': 'Label', size: 12 });
        kids.push(el('div', { class: 'tp-form' }, el('label', { class: 'fld' }, `Port at ${name(e.a)}`, ap), el('label', { class: 'fld' }, `Port at ${name(e.b)}`, bp), el('label', { class: 'fld' }, 'Label', lb),
          el('div', { class: 'mg-row' }, btn('Save', async () => { await call(`/api/netmap/links/${encodeURIComponent(e.id)}`, 'PUT', { a_port: ap.value, b_port: bp.value, label: lb.value }); tpLoad(); }, 'pri sm'),
            btn('Remove', async () => { await call(`/api/netmap/links/${encodeURIComponent(e.id)}`, 'DELETE'); TP.sel = null; tpLoad(); }, 'danger sm'))));
      } else {
        kids.push(btn('Hide this link', async () => { await call('/api/netmap/hidden', 'POST', { key: e.id, label: tpEdgeText(e) }); TP.sel = null; tpLoad(); }, 'sm'),
          el('p', { class: 'small muted' }, 'Hidden for everyone, and stays hidden as discovery runs again. Listed below the map, where it can be shown again.'));
      }
    }
    box.replaceChildren(...kids);
    return;
  }
  const rows = [['Kind', TP_TYPES[n.type] || n.type], n.address ? ['Address', n.address] : null, n.model ? ['Model', n.model] : null, n.version ? ['Version', n.latest && n.latest !== n.version ? `${n.version} (${n.latest} is out)` : n.version] : null,
    n.kind === 'device' || n.kind === 'host' ? ['Status', n.status] : null, n.cpu != null ? ['CPU', `${Math.round(n.cpu)}%`] : null, n.mem != null ? ['Memory', `${Math.round(n.mem)}%`] : null,
    n.uptime ? ['Up for', n.uptime] : null, n.up ? ['Way up', d.nodes.find((x) => x.id === n.up)?.name || n.up] : null, n.seen_by?.length ? ['Heard by', [...new Set(n.seen_by)].join(', ')] : null,
    n.description ? ['Says', n.description] : null, n.notes ? ['Notes', n.notes] : null].filter(Boolean);
  const kids = [el('div', { class: 'mg-row tp-side-hd' }, el('b', {}, n.name), close), el('dl', { class: 'tp-dl' }, ...rows.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, String(v))]))];
  if (n.members?.length) kids.push(el('details', { open: true }, el('summary', { class: 'small' }, `${n.members.length} heard on that port`), el('ul', { class: 'small' }, ...n.members.map((m) => el('li', {}, m)))));
  const acts = el('div', { class: 'mg-row' });
  if (n.kind === 'device') acts.append(btn('Open device', () => tpOpen(n), 'pri sm'));
  if (n.kind === 'host') acts.append(el('a', { class: 'mg-btn sm', href: `/#host=${encodeURIComponent(n.name)}` }, 'Open host'));
  acts.append(...[1, 2, 3].map((k) => btn(`${k} hop${k > 1 ? 's' : ''}`, () => { TP.focus = n.id; TP.hops = k; TP.fitted = false; tpSync(); tpDraw(); tpLists(); TP.drawFocus?.(); }, 'sm')));
  if (manage) acts.append(btn(TP.connect === n.id ? 'Cancel link' : 'Draw a link from here', () => { TP.connect = TP.connect === n.id ? null : n.id; tpNote(TP.connect ? `Now click what ${n.name} connects to.` : ''); tpDraw(); tpSide(); }, 'sm'));
  kids.push(acts);
  if (n.clients?.total) {
    const list = n.clients.list || [];
    kids.push(el('details', { open: TP.side === 'clients' }, el('summary', { class: 'small' }, `${n.clients.total} clients${n.clients.wifi ? `, ${n.clients.wifi} on Wi-Fi` : ''}`),
      el('div', { class: 'tp-clients' }, table(['Name', 'Address', 'MAC', 'Where'], list.map((c) => [c.name || '', c.ip || '', el('span', { class: 'mono' }, c.mac), c.wifi ? `${c.ssid || 'Wi-Fi'}${c.signal ? ` ${c.signal} dBm` : ''}` : c.iface || 'port not known'])))));
  }
  if (manage && (n.kind === 'external' || n.kind === 'own')) {
    const nm = el('input', { value: n.name, 'aria-label': 'Name', size: 16 });
    const kd = el('select', { 'aria-label': 'Type' }, ...TP_OWN.map((k) => el('option', { value: k, selected: k === n.type }, TP_TYPES[k])));
    const notes = n.kind === 'own' ? el('input', { value: n.notes || '', 'aria-label': 'Notes', size: 16 }) : null;
    const addr = n.kind === 'own' ? el('input', { value: n.address || '', 'aria-label': 'Address', size: 16 }) : null;
    const save = n.kind === 'own'
      ? () => call(`/api/netmap/nodes/${encodeURIComponent(n.id)}`, 'PUT', { name: nm.value, kind: kd.value, address: addr.value, notes: notes.value })
      : () => call(`/api/netmap/neighbours/${encodeURIComponent(n.id)}`, 'PUT', { name: nm.value, kind: kd.value });
    kids.push(el('div', { class: 'tp-form' }, el('label', { class: 'fld' }, 'Name', nm), el('label', { class: 'fld' }, 'Type', kd), addr ? el('label', { class: 'fld' }, 'Address', addr) : null, notes ? el('label', { class: 'fld' }, 'Notes', notes) : null,
      el('div', { class: 'mg-row' }, btn('Save', async () => { await save(); tpLoad(); }, 'pri sm'),
        n.kind === 'external' && n.named ? btn('Back to what discovery says', async () => { await call(`/api/netmap/neighbours/${encodeURIComponent(n.id)}`, 'PUT', { name: null, kind: null }); tpLoad(); }, 'sm') : null,
        n.kind === 'own' ? btn('Delete', async () => { await call(`/api/netmap/nodes/${encodeURIComponent(n.id)}`, 'DELETE'); TP.sel = null; tpLoad(); }, 'danger sm') : null)));
  }
  box.replaceChildren(...kids);
}

function tpAddNodeForm() {
  if (!can('devices.manage')) return null;
  const nm = el('input', { placeholder: 'ISP modem', 'aria-label': 'Name', size: 14 });
  const kd = el('select', { 'aria-label': 'Type' }, ...TP_OWN.map((k) => el('option', { value: k }, TP_TYPES[k])));
  const ad = el('input', { placeholder: 'optional', 'aria-label': 'Address', size: 14 });
  return el('details', { class: 'tp-add' }, el('summary', {}, 'Add your own node'),
    el('p', { class: 'small muted' }, 'Something discovery cannot see: the internet, the ISP modem, a firewall from another vendor, an unmanaged switch. An internet, modem, firewall or router node is the top of its part of the map.'),
    el('div', { class: 'tp-form' }, el('label', { class: 'fld' }, 'Name', nm), el('label', { class: 'fld' }, 'Type', kd), el('label', { class: 'fld' }, 'Address', ad),
      btn('Add', async () => { const got = await call('/api/netmap/nodes', 'POST', { name: nm.value, kind: kd.value, address: ad.value }); if (got.error) { tpNote(got.error, 'bad'); return; } TP.sel = got.id; TP.connect = got.id; tpNote(`Now click what ${got.name} connects to.`); tpLoad(); }, 'pri sm')));
}

async function tpConnectTo(id) {
  const from = TP.connect;
  TP.connect = null;
  const name = (x) => TP.data.nodes.find((n) => n.id === x)?.name;
  const got = await call('/api/netmap/links', 'POST', { a: from, b: id, a_name: name(from), b_name: name(id) });
  if (got.error) { tpNote(got.error, 'bad'); return; }
  TP.sel = got.id;
  tpNote('Linked. Type the port at each end and a label, if you like.');
  tpLoad();
}

// ── lists under the map ────────────────────────────────────────────
function tpLists() {
  const box = document.getElementById('tp-lists');
  if (!box) return;
  const d = TP.data, vis = tpVisible();
  const name = (id) => d.nodes.find((n) => n.id === id)?.name || id;
  const manage = can('devices.manage');
  const kids = [];
  const C = tpColors();
  const key = (label, stroke, dash) => el('span', { class: 'tp-key' }, (() => { const s = tpS('svg', { width: 26, height: 10, 'aria-hidden': 'true' }); s.append(tpS('line', { x1: 1, x2: 25, y1: 5, y2: 5, stroke, 'stroke-width': 2, 'stroke-dasharray': dash })); return s; })(), label);
  kids.push(el('div', { class: 'tp-legend' }, key('Cable (LLDP)', C.line), key('Root port (way up)', C.pri), key('VLAN / bridge only', C.line, '2 3'), key('Tunnel', C.pri, '1 4'), key('OSPF', C.ospf, '1 4'),
    key('Shared segment', C.seg, '6 4'), key('Drawn by hand', C.hand, '7 4'), key('Blocked or down', C.bad, '6 4'), key('Seen in ARP', C.line, '3 5'), el('span', { class: 'tp-key' }, el('b', { style: `color:${C.warn}` }, '★'), ' STP root'), el('span', { class: 'tp-key' }, '┄ dashed card: not managed')));
  const links = vis.edges.filter((e) => e.kind !== 'hand');
  kids.push(el('div', { class: 'mg-card' }, el('h2', {}, `Discovered links (${links.length})`), links.length ? table(['From', 'Local port', 'Remote port', 'To', 'Kind', 'Heard by', 'STP role', 'Status'],
    links.map((e) => [name(e.a), el('span', { class: 'mono' }, e.a_port || ''), el('span', { class: 'mono' }, e.b_port || ''), name(e.b), TP_KIND_LABEL[e.kind] || e.kind, (e.protos || []).join(', '), [e.a_role, e.b_role].filter(Boolean).join(' / '),
      el('span', { class: e.status === 'up' ? 'ok' : 'bad' }, e.status)]), (i) => { TP.sel = links[i].id; tpDraw(); tpSide(); }) : el('p', { class: 'muted small' }, 'None yet. Devices report their neighbours when they are read; LLDP has to be on for them to hear each other.')));
  // spanning tree
  const stp = d.stp || { trees: [], off: [], notes: [] };
  if (stp.trees.length || stp.off.length) {
    kids.push(el('div', { class: 'mg-card' }, el('h2', {}, 'Spanning tree'),
      ...stp.notes.map((x) => el('p', { class: x.level === 'warn' ? 'warn small' : 'muted small' }, x.text)),
      ...stp.trees.map((t) => el('div', { class: 'tp-tree' }, el('b', { class: 'small' }, `Root: ${t.root ? `${t.root.device} ${t.root.bridge}` : 'not managed here'}${t.root_id ? ` · ${t.root_id}` : ''}`),
        table(['Device', 'Bridge', 'Mode', 'Priority', 'Root port', 'Cost'], t.bridges.map((b) => [b.root ? `★ ${b.device}` : b.device, b.bridge, b.mode || '', el('span', { class: 'mono' }, b.priority || ''), b.root_port || '', b.cost || ''])))),
      stp.off.length ? el('p', { class: 'small' }, `Spanning tree off: ${stp.off.map((b) => `${b.device} ${b.bridge}`).join(', ')}`) : null,
      el('p', { class: 'small muted' }, 'Lowest priority wins root, a tie the lowest MAC. Choose it: core 0x1000, distribution 0x2000 to 0x4000, access switches 0x8000, access points 0xF000 so one never ends up root. Change it from Compose, through the device\'s rollback timer.')));
  }
  if (d.hand.length) {
    kids.push(el('div', { class: 'mg-card' }, el('h2', {}, `Links drawn by hand (${d.hand.length})`), table(['From', 'To', 'Ports', 'Label', 'By', ''], d.hand.map((x) => [name(x.a), name(x.b), [x.a_port, x.b_port].filter(Boolean).join(' ↔ '), x.label || '', x.by || '',
      manage ? btn('Remove', async () => { await call(`/api/netmap/links/${encodeURIComponent(x.id)}`, 'DELETE'); tpLoad(); }, 'danger sm') : '']))));
  }
  if (d.hidden.length) {
    kids.push(el('div', { class: 'mg-card' }, el('h2', {}, `Links hidden by hand (${d.hidden.length})`), table(['Link', 'Hidden by', 'When', ''], d.hidden.map((x) => [x.label || x.key, x.by || '', when(x.at),
      manage ? btn('Show again', async () => { await call(`/api/netmap/hidden?key=${encodeURIComponent(x.key)}`, 'DELETE'); tpLoad(); }, 'sm') : '']))));
  }
  const orphans = vis.nodes.filter((n) => n.kind === 'device' && !n.linked);
  if (orphans.length) {
    kids.push(el('div', { class: 'mg-card' }, el('h2', {}, `Devices with no known connections (${orphans.length})`),
      el('p', { class: 'small muted' }, 'Usually neighbour discovery is off on it, it connects through equipment not managed here, or it really has no neighbours. Draw a link to place it.'),
      el('p', {}, ...orphans.map((n) => el('button', { type: 'button', class: 'chip', onclick: () => tpPick(n.id) }, n.name)))));
  }
  box.replaceChildren(...kids);
}

// ── export: the whole map as shown, light or dark ───────────────────
function tpExportSvg() {
  const vis = tpVisible();
  const { w, h } = tpSize();
  const xs = vis.nodes.map((n) => tpAt(n.id).x), ys = vis.nodes.map((n) => tpAt(n.id).y);
  const minX = Math.min(...xs) - 40, minY = Math.min(...ys) - 40, W = Math.max(...xs) + w + 40 - minX, H = Math.max(...ys) + h + 60 - minY;
  const svg = tpS('svg', { xmlns: TP_SVG, width: W, height: H, viewBox: `${minX} ${minY} ${W} ${H}`, 'font-family': 'Inter, system-ui, sans-serif' });
  svg.append(tpS('rect', { x: minX, y: minY, width: W, height: H, fill: tpColors().bg }));
  const copy = TP.root.cloneNode(true);
  copy.removeAttribute('transform');
  copy.querySelectorAll('.tp-hit').forEach((x) => x.remove());
  svg.append(copy);
  return { svg, W, H };
}

function tpFileName(ext) {
  const what = TP.focus ? (TP.data.nodes.find((n) => n.id === TP.focus)?.name || 'map') : 'network';
  return `topology-${what.replace(/[^\w.-]+/g, '_')}-${new Date().toISOString().slice(0, 10)}.${ext}`;
}

function tpDownload(blob, name) {
  const a = el('a', { href: URL.createObjectURL(blob), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

function tpExport(kind) {
  const { svg, W, H } = tpExportSvg();
  const text = new XMLSerializer().serializeToString(svg);
  if (kind === 'svg') { tpDownload(new Blob([text], { type: 'image/svg+xml' }), tpFileName('svg')); return; }
  const scale = Math.max(0.5, Math.min(2, 16000 / Math.max(W, H)));     // twice the size for sharp text, less for a very large map
  const img = new Image();
  img.onload = () => {
    const c = document.createElement('canvas');
    c.width = Math.round(W * scale); c.height = Math.round(H * scale);
    const ctx = c.getContext('2d');
    ctx.scale(scale, scale);
    ctx.drawImage(img, 0, 0);
    c.toBlob((b) => b && tpDownload(b, tpFileName('png')), 'image/png');
  };
  img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(text)}`;
}

// ── the view ────────────────────────────────────────────────────────
function tpSync() {
  if (MG.view !== 'topology') return;
  const q = {};
  if (TP.focus) { q.focus = TP.focus; q.hops = String(TP.hops); }
  sfReplaceHash(sfFormatHash(['topology'], q));
}

function tpReadQuery(q) {
  if (!q) return;
  TP.focus = q.get('focus') || null;
  TP.hops = Math.max(1, Math.min(3, Number(q.get('hops')) || 1));
  TP.fitted = false;
}

async function tpLoad() {
  try {
    TP.data = await call('/api/netmap');
    TP.pos = { ...(TP.data.positions || {}) };
    tpDraw(); tpSide(); tpLists();
    const s = document.getElementById('tp-sum');
    if (s) {
      const devs = TP.data.nodes.filter((n) => n.kind === 'device');
      s.textContent = `${devs.length} devices · ${TP.data.edges.length} links · ${TP.data.clients} clients · read ${fmtAgo(TP.data.generated_at)}`;
    }
  } catch (err) { tpNote(err.message, 'bad'); }
}

async function viewTopology(box) {
  tpLoadPrefs();
  const opt = (label, key, choices) => {
    const s = el('select', { 'aria-label': label, onchange: () => { TP.opt[key] = s.value; tpSavePrefs(); if (key === 'cards' || key === 'layout') TP.fitted = false; tpDraw(); } }, ...choices.map(([v, l]) => el('option', { value: v, selected: TP.opt[key] === v }, l)));
    return el('label', { class: 'fld' }, label, s);
  };
  const check = (label, key) => el('label', { class: 'tp-check' }, el('input', { type: 'checkbox', checked: TP.opt[key], onchange: (ev) => { TP.opt[key] = ev.target.checked; tpSavePrefs(); TP.fitted = false; tpDraw(); tpLists(); } }), label);
  const manage = can('devices.manage');
  const bar = el('div', { class: 'tp-bar' },
    opt('Cards', 'cards', [['detailed', 'Detailed'], ['compact', 'Compact']]), opt('Links', 'links', [['curved', 'Curved'], ['straight', 'Straight']]),
    opt('Layout', 'layout', [['td', 'Top down'], ['lr', 'Left to right']]), opt('Port labels', 'ports', [['bond', 'Short + bond'], ['short', 'Short'], ['full', 'Full'], ['off', 'Off']]),
    check('Show clients', 'clients'), check('Hosts not placed', 'hosts'),
    el('span', { class: 'tp-sp' }),
    manage ? btn('Arrange', async () => {
      const ids = tpVisible().nodes.map((n) => n.id);
      for (const id of ids) delete TP.pos[id];
      await call('/api/netmap/layout/reset', 'POST', { keys: ids });
      TP.fitted = false; tpDraw();
    }, 'sm') : null,
    manage ? btn('Reset layout', async () => {
      if (!(await confirmDialog({ title: 'Reset the layout?', body: 'Every card goes back to where the automatic layout puts it, for everyone. Colours and drawn links stay.', confirm: 'Reset', danger: true }))) return;
      await call('/api/netmap/layout/reset', 'POST', {}); TP.pos = {}; TP.fitted = false; tpLoad();
    }, 'sm') : null,
    btn('Export PNG', () => tpExport('png'), 'sm'), btn('Export SVG', () => tpExport('svg'), 'sm'), btn('Refresh', tpLoad, 'sm'));
  const focusBar = el('div', { class: 'mg-row tp-focus', id: 'tp-focus' });
  const svg = tpS('svg', { class: 'tp-svg', role: 'application', 'aria-label': 'Network topology. Drag to pan, wheel to zoom, drag a card to move it.' });
  const root = tpS('g');
  svg.append(root);
  const stage = el('div', { class: 'mpcanvas tp-stage' }, svg,
    el('div', { class: 'tp-zoom' }, btn('+', () => tpZoom(1.2), 'sm'), btn('−', () => tpZoom(1 / 1.2), 'sm'), btn('Fit', tpFit, 'sm')));
  TP.svg = svg; TP.root = root; TP.stage = stage; TP.fitted = false;
  svg.addEventListener('pointerdown', (ev) => {
    if (ev.button !== 0) return;
    TP.pan = { sx: ev.clientX, sy: ev.clientY, vx: TP.view.x, vy: TP.view.y, moved: false };
    svg.setPointerCapture?.(ev.pointerId);
    stage.classList.add('panning');
  });
  svg.addEventListener('click', (ev) => { if (ev.target === svg && TP.sel) { TP.sel = null; tpDraw(); tpSide(); } });
  svg.addEventListener('pointermove', tpPointerMove);
  svg.addEventListener('pointerup', tpPointerUp);
  svg.addEventListener('pointercancel', tpPointerUp);
  svg.addEventListener('wheel', (ev) => { ev.preventDefault(); const r = svg.getBoundingClientRect(); tpZoom(ev.deltaY < 0 ? 1.12 : 1 / 1.12, ev.clientX - r.left, ev.clientY - r.top); }, { passive: false });
  const side = el('aside', { class: 'tp-side', id: 'tp-side', 'aria-label': 'Selected' });
  box.replaceChildren(
    el('div', { class: 'mg-card tp-card-wrap' }, bar, focusBar, el('p', { class: 'small muted', id: 'tp-sum' }, 'Loading…'), el('p', { class: 'small', id: 'tp-note' }),
      el('div', { class: 'tp-body' }, stage, side)),
    el('div', { id: 'tp-lists' }));
  const drawFocus = () => {
    if (!TP.focus) { focusBar.replaceChildren(); return; }
    const n = TP.data?.nodes.find((x) => x.id === TP.focus);
    focusBar.replaceChildren(el('span', { class: 'small' }, `Around ${n?.name || TP.focus}:`), ...[1, 2, 3].map((k) => el('button', { type: 'button', class: 'mg-btn sm', 'aria-pressed': String(TP.hops === k), onclick: () => { TP.hops = k; TP.fitted = false; tpSync(); tpDraw(); tpLists(); drawFocus(); } }, `${k} hop${k > 1 ? 's' : ''}`)),
      btn('Whole map', () => { TP.focus = null; TP.fitted = false; tpSync(); tpDraw(); tpLists(); drawFocus(); }, 'sm'));
  };
  TP.drawFocus = drawFocus;
  await tpLoad();
  drawFocus();
}
