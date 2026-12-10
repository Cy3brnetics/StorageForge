'use strict';
/* Network dashboard: how the fleet stands, and what to handle first. Reachability, clients over time, each device with its version and
   load, things to handle worst first, the mix, the busiest interfaces and the latest network activity. Everything comes from
   /api/netdash, which reads what readings already hold; nothing here talks to a device. Loaded after manage.js. DOM APIs only. */

const ND = { range: '6h', timer: null };
const ND_ROLES = { router: 'Routers', switch: 'Switches', ap: 'Access points', firewall: 'Firewalls', host: 'Linux hosts', unknown: 'Not read yet' };
const ND_ROLE_TAG = { router: 'RT', switch: 'SW', ap: 'AP', firewall: 'FW', unknown: '?' };
const ND_SVG = 'http://www.w3.org/2000/svg';

function ndSvg(tag, attrs = {}, ...kids) {
  const n = document.createElementNS(ND_SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) n.setAttribute(k, String(v));
  for (const k of kids) if (k != null) n.append(k);
  return n;
}

function ndPct(v) { return v == null ? '–' : `${Number(v).toFixed(v >= 99.95 || v < 10 ? 1 : 1)}%`; }

function ndBar(value, max, cls = '') {
  const pct = max ? Math.max(0, Math.min(100, (value / max) * 100)) : 0;
  return el('div', { class: `nd-bar ${cls}`, role: 'img', 'aria-label': `${value} of ${max}` }, el('span', { style: `width:${pct.toFixed(1)}%` }));
}

function ndMeter(label, v) {
  const cls = v == null ? '' : v >= 90 ? 'bad' : v >= 75 ? 'warn' : 'ok';
  return el('div', { class: 'nd-meter' }, el('span', { class: 'small muted' }, label), ndBar(v || 0, 100, cls), el('b', { class: 'small mono' }, v == null ? '–' : `${Math.round(v)}%`));
}

// Clients over the range: one bar per bucket, the most the bucket saw. Labels at the start, middle and end.
function ndChart(points, bucket) {
  const W = 640, H = 170, padL = 34, padB = 22, padT = 8;
  const svg = ndSvg('svg', { class: 'nd-chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `Connected clients, ${points.length} buckets` });
  if (!points.length) {
    svg.append(ndSvg('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle', class: 'nd-axis' }, 'No history yet: a sample is taken every five minutes after the devices are read.'));
    return svg;
  }
  const max = Math.max(4, ...points.map((p) => p.clients));
  const top = Math.ceil(max / 4) * 4;
  const plotW = W - padL - 6, plotH = H - padB - padT;
  for (let i = 0; i <= 4; i++) {
    const y = padT + plotH - (plotH * i) / 4;
    svg.append(ndSvg('line', { x1: padL, x2: W - 6, y1: y, y2: y, class: 'nd-grid' }), ndSvg('text', { x: padL - 6, y: y + 4, 'text-anchor': 'end', class: 'nd-axis' }, String((top * i) / 4)));
  }
  const step = plotW / points.length, bw = Math.max(1, step * 0.72);
  points.forEach((p, i) => {
    const h = (p.clients / top) * plotH;
    const x = padL + i * step + (step - bw) / 2;
    const wh = (p.wireless / top) * plotH;
    svg.append(ndSvg('rect', { x, y: padT + plotH - h, width: bw, height: Math.max(0, h), rx: 1.5, class: 'nd-col' }, ndSvg('title', {}, `${fmtTime(p.at)}: ${p.clients} clients, ${p.wireless} on Wi-Fi, ${p.online}/${p.devices} devices answering`)));
    if (wh > 0) svg.append(ndSvg('rect', { x, y: padT + plotH - wh, width: bw, height: wh, rx: 1.5, class: 'nd-col-wifi' }));
  });
  const fmt = (t) => (bucket >= 86400 / 4 ? fmtDate(t).slice(5) : fmtClock(t).slice(0, 5));      // the kernel's formatters: a day's buckets by date, shorter ones by clock
  for (const i of [0, Math.floor(points.length / 2), points.length - 1]) {
    svg.append(ndSvg('text', { x: padL + i * step + step / 2, y: H - 6, 'text-anchor': i === 0 ? 'start' : i === points.length - 1 ? 'end' : 'middle', class: 'nd-axis' }, fmt(points[i].at)));
  }
  return svg;
}

function ndSpark(points) {
  const svg = ndSvg('svg', { class: 'nd-spark', viewBox: '0 0 120 28', 'aria-hidden': 'true' });
  if (points.length > 1) {
    const max = Math.max(1, ...points.map((p) => p.clients));
    svg.append(ndSvg('path', { d: points.map((p, i) => `${i ? 'L' : 'M'}${((i / (points.length - 1)) * 118 + 1).toFixed(1)} ${(26 - (p.clients / max) * 24).toFixed(1)}`).join(' ') }));
  }
  return svg;
}

// Again, in place: a refresh is not a step in the history
function ndReload() { const was = MG.applying; MG.applying = true; try { setView('dash'); } finally { MG.applying = was; } }

function ndOpenDevice(name) { MG.device = name; setView('devices'); }

function ndDot(status) { return el('span', { class: `nd-dot ${status}`, title: { up: 'answering', down: 'not answering', stale: 'not read for a while', unknown: 'never read' }[status] || status }); }

async function viewDash(box) {
  clearTimeout(ND.timer);
  const d = await call(`/api/netdash?range=${encodeURIComponent(ND.range)}`);
  const s = d.summary;
  const kids = [];

  // the range and what can be done from here
  const seg = el('div', { class: 'mg-seg', role: 'group', 'aria-label': 'Clients chart range' }, ...['1h', '6h', '24h', '7d'].map((r) => el('button', { type: 'button', 'aria-pressed': String(ND.range === r), onclick: () => { ND.range = r; ndReload(); } }, r)));
  const readAll = can('devices.manage') && d.devices.length ? btn('Read every device now', async (ev) => {
    const b = ev.currentTarget; let done = 0;
    for (const dev of d.devices) { b.textContent = `Reading ${++done}/${d.devices.length}…`; try { await call(`/api/devices/${encodeURIComponent(dev.name)}/read`, 'POST', {}); } catch { /* its error shows on the next look */ } }
    ndReload();
  }) : null;
  kids.push(el('div', { class: 'mg-row nd-actions' }, seg, readAll, el('a', { class: 'mg-btn', href: '#/topology' }, 'Topology'), can('map.view') ? el('a', { class: 'mg-btn', href: '#/map' }, 'Network map') : null, btn('Refresh', ndReload)));

  if (d.updates.length) {
    kids.push(el('div', { class: 'nd-banner', role: 'status' }, el('b', {}, 'Updates available'),
      el('span', {}, ...d.updates.flatMap((u, i) => [i ? ' · ' : '', el('a', { href: '#', onclick: (ev) => { ev.preventDefault(); ndOpenDevice(u.name); } }, u.name), el('span', { class: 'muted small' }, ` ${u.version} → ${u.latest}`)])),
      el('span', { class: 'muted small' }, 'As each device last heard from its own update check. Nothing here downloads or installs.')));
  }

  // how it stands
  const down = d.devices.filter((x) => x.status === 'down').length;
  const verdict = !s.devices ? ['muted', 'No network devices yet', 'Add a router or switch under Devices.']
    : s.critical ? ['bad', `${s.critical} need${s.critical === 1 ? 's' : ''} attention now`, `${down} of ${s.devices} devices not answering`]
      : s.attention ? ['warn', `${s.attention} thing${s.attention === 1 ? '' : 's'} to look at`, `${s.online} of ${s.devices} devices answering`]
        : ['ok', 'All systems nominal', `${s.online} of ${s.devices} reachable`];
  const kpi = (label, value, extra) => el('div', { class: 'nd-kpi' }, el('span', { class: 'pve-kpi-lbl' }, label), el('b', {}, value), extra || null);
  kids.push(el('div', { class: 'mg-card nd-status' },
    el('div', { class: 'nd-verdict' }, el('span', { class: `nd-big-dot ${verdict[0]}` }), el('div', {}, el('b', {}, verdict[1]), el('span', { class: 'muted small' }, verdict[2]))),
    el('div', { class: 'nd-reach' }, el('div', { class: 'mg-row nd-reach-hd' }, el('span', { class: 'small muted' }, 'Reachability'), el('span', { class: 'small mono' }, `${s.online}/${s.devices} online`)), ndBar(s.online, s.devices || 1, s.online === s.devices ? 'ok' : down ? 'bad' : 'warn'),
      s.hosts ? el('div', { class: 'mg-row nd-reach-hd' }, el('span', { class: 'small muted' }, 'Linux hosts reporting'), el('span', { class: 'small mono' }, `${s.hosts_ok}/${s.hosts}`)) : null,
      s.hosts ? ndBar(s.hosts_ok, s.hosts, s.hosts_ok === s.hosts ? 'ok' : 'warn') : null),
    kpi('Active clients', String(s.clients), ndSpark(d.series.points)),
    kpi('Wireless', String(s.wireless)),
    kpi('To handle', s.attention ? String(s.attention) : 'none'),
    kpi('Availability 30d', ndPct(s.availability))));

  // clients over time, and the devices
  const devRows = d.devices.length ? d.devices.map((x) => el('button', { type: 'button', class: 'nd-dev', onclick: () => ndOpenDevice(x.name), title: x.error || '' },
    ndDot(x.status),
    el('span', { class: 'nd-dev-name' }, el('b', {}, x.name), el('span', { class: 'muted small mono' }, x.model || x.label)),
    el('span', { class: `small mono ${x.update ? 'warn' : 'muted'}`, title: x.update ? `${x.latest} is out` : '' }, x.update ? `↑ ${x.version}` : x.version || ''),
    x.availability != null ? el('span', { class: 'small mono muted', title: 'answering, over 30 days' }, ndPct(x.availability)) : el('span', {}),
    el('span', { class: 'chip', title: ND_ROLES[x.role] || x.role }, ND_ROLE_TAG[x.role] || x.role))) : [el('p', { class: 'muted small' }, 'None yet.')];
  kids.push(el('div', { class: 'nd-grid2' },
    el('div', { class: 'mg-card' }, el('div', { class: 'mg-row nd-card-hd' }, el('h2', {}, 'Connected clients'), el('span', { class: 'small muted' }, `last ${d.series.range} · ${Math.round(d.series.bucket / 60)} min buckets`), el('b', { class: 'nd-num' }, String(s.clients))),
      ndChart(d.series.points, d.series.bucket), el('p', { class: 'small muted' }, el('span', { class: 'nd-key nd-col' }), ' all clients  ', el('span', { class: 'nd-key nd-col-wifi' }), ' on Wi-Fi. A client seen by several devices counts once.')),
    el('div', { class: 'mg-card' }, el('div', { class: 'mg-row nd-card-hd' }, el('h2', {}, 'Devices'), el('a', { class: 'small', href: '#/devices' }, 'Manage →')), el('div', { class: 'nd-devs' }, ...devRows))));

  // what to handle, and how loaded each device is
  const lvl = { crit: 'bad', warn: 'warn', note: 'muted' };
  const handle = d.insights.length ? el('ul', { class: 'nd-list' }, ...d.insights.slice(0, 40).map((i) => el('li', { class: `nd-ins ${i.level}` },
    el('span', { class: `chip ${lvl[i.level] || ''}` }, i.level === 'crit' ? 'critical' : i.level === 'warn' ? 'warning' : 'note'),
    el('span', {}, i.text),
    i.device && d.devices.some((x) => x.name === i.device) ? el('a', { href: '#', class: 'small', onclick: (ev) => { ev.preventDefault(); ndOpenDevice(i.device); } }, 'open') : null)))
    : el('p', { class: 'ok' }, 'Nothing to handle.');
  const cap = d.capacity.length ? el('div', { class: 'nd-caps' }, ...d.capacity.map((c) => el('div', { class: 'nd-cap' }, el('b', { class: 'small' }, c.name), ndMeter('CPU', c.cpu), ndMeter('Memory', c.mem))))
    : el('p', { class: 'muted small' }, 'No device has reported its load yet.');
  kids.push(el('div', { class: 'nd-grid2' }, el('div', { class: 'mg-card' }, el('h2', {}, 'Things to handle'), handle), el('div', { class: 'mg-card' }, el('h2', {}, 'Capacity'), cap)));

  // the mix, the busiest interfaces and the latest activity
  const mixTotal = Object.values(d.mix).reduce((a, b) => a + b, 0) || 1;
  const mix = el('div', { class: 'nd-mix' }, ...Object.entries(d.mix).sort((a, b) => b[1] - a[1]).map(([k, v]) => el('div', {}, el('div', { class: 'mg-row nd-reach-hd' }, el('span', {}, ND_ROLES[k] || k), el('b', { class: 'mono' }, String(v))), ndBar(v, mixTotal))));
  const maxTalk = Math.max(1, ...d.talkers.map((t) => t.bytes));
  const talk = d.talkers.length ? el('ol', { class: 'nd-talk' }, ...d.talkers.map((t) => el('li', {}, el('div', { class: 'mg-row nd-reach-hd' }, el('span', { class: 'mono small' }, `${t.host} ${t.iface}`), el('b', { class: 'small mono' }, fmtBytes(t.bytes))), ndBar(t.bytes, maxTalk))))
    : el('p', { class: 'muted small' }, d.traffic ? 'Not enough readings in the last day yet.' : 'Traffic monitoring is off. ', d.traffic ? null : el('a', { href: '#/traffic' }, 'Turn it on under Traffic'));
  const act = d.activity.length ? el('ul', { class: 'nd-act' }, ...d.activity.map((a) => el('li', {}, el('span', { class: 'mono small muted' }, fmtClock(a.at)),
    el('span', { class: `nd-dot ${a.outcome === 'ok' ? 'up' : a.outcome === 'failed' ? 'down' : 'stale'}` }),
    el('span', { class: 'small' }, el('b', {}, a.host || ''), ` ${a.action.replace(/\./g, ' ')}`, el('span', { class: 'muted' }, ` by ${a.actor}`), a.detail?.error ? el('span', { class: 'bad' }, ` · ${String(a.detail.error).slice(0, 80)}`) : null))))
    : el('p', { class: 'muted small' }, 'Nothing yet, or not for this account to see.');
  kids.push(el('div', { class: 'nd-grid3' },
    el('div', { class: 'mg-card' }, el('h2', {}, 'Mix'), mix),
    el('div', { class: 'mg-card' }, el('div', { class: 'mg-row nd-card-hd' }, el('h2', {}, 'Busiest interfaces'), el('span', { class: 'small muted' }, 'by bytes · 24h')), talk),
    el('div', { class: 'mg-card' }, el('h2', {}, 'Activity'), act)));

  box.replaceChildren(...kids);
  ND.timer = setTimeout(() => { if (MG.view === 'dash' && !document.hidden) ndReload(); }, 60000);
}
