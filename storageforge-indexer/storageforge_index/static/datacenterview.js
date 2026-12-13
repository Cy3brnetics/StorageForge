'use strict';
/* The Datacenter page (/datacenter): the estate at a glance. The overview, hardware and locations come from /api/datacenter (hosts.view);
   jobs and logs from their own routes, each shown only to someone who may read it. Each card has its own loading, empty and error state,
   so one that fails leaves the others standing. Setting a location takes map.edit. Every string goes through t() (locales/en.json). */

const DC = { data: null, sort: { key: 'host', dir: 1 } };
const DC_STATE = { online: 'st-ok', offline: 'st-failed', stale: 'st-warn', never: 'st-warn' };

const dcCard = (id) => document.getElementById(id);
function dcLoading(id) {
  const box = dcCard(id);
  box.setAttribute('aria-busy', 'true');
  box.replaceChildren(el('p', { class: 'muted small' }, t('dc.loading')));
}
function dcDone(id, ...kids) {
  const box = dcCard(id);
  box.removeAttribute('aria-busy');
  box.replaceChildren(...kids.filter((k) => k != null && k !== false));
}
function dcEmpty(id, message, link) {
  dcDone(id, el('p', { class: 'muted dc-empty' }, message), link || null);
}
function dcError(id, err, retry) {
  dcDone(id, el('p', { class: 'st-failed', role: 'alert' }, t('dc.error', { error: err && err.message ? err.message : String(err) })),
    retry ? button(t('dc.retry'), retry, 'btn sm') : null);
}
function dcDenied(id) { dcEmpty(id, t('dc.denied')); }
const dcPct = (used, total) => (total ? Math.round((used * 100) / total) : 0);

function dcTile(value, label, sub, cls = '') {
  return el('div', { class: `pve-kpi ${cls}` }, el('span', { class: 'pve-kpi-lbl' }, label), el('b', {}, String(value)), sub ? el('small', {}, sub) : null);
}

function dcBar(used, total) {
  const pct = dcPct(used, total);
  const cls = pct >= 90 ? 'bad' : pct >= 75 ? 'warn' : 'ok';
  return el('span', { class: 'dc-bar', role: 'img', 'aria-label': t('dc.bar', { pct, used: fmtBytes(used), total: fmtBytes(total) }) },
    el('span', { class: `dc-fill ${cls}`, style: `width:${Math.min(100, pct)}%` }));
}

/* ── fleet ──────────────────────────────────────────────────────────── */
function dcFleet(d) {
  const f = d.fleet;
  if (!f.hosts) {
    dcEmpty('dc-fleet', t('dc.fleet.empty'), el('a', { class: 'btn pri', href: '/#/topo/jobs' }, t('dc.fleet.scan')));
    return;
  }
  dcDone('dc-fleet',
    dcTile(f.hosts, t('dc.fleet.hosts'), t('dc.fleet.hosts.sub', { online: f.online }), 'accent'),
    dcTile(f.online, t('dc.fleet.online'), t('dc.fleet.online.sub'), f.online === f.hosts ? 'ok' : ''),
    dcTile(f.offline, t('dc.fleet.offline'), t('dc.fleet.offline.sub'), f.offline ? 'bad' : 'ok'),
    dcTile(f.stale + f.never, t('dc.fleet.stale'), t('dc.fleet.stale.sub', { days: Math.round(d.stale_after / 86400) }), f.stale + f.never ? 'warn' : 'ok'),
    dcTile(f.pools, t('dc.fleet.pools'), f.pools_degraded ? t('dc.fleet.pools.bad', { n: f.pools_degraded }) : t('dc.fleet.pools.ok'), f.pools_degraded ? 'bad' : 'ok'),
    dcTile(f.disks, t('dc.fleet.disks'), f.smart_fail || f.smart_warn ? t('dc.fleet.disks.bad', { fail: f.smart_fail, warn: f.smart_warn }) : t('dc.fleet.disks.ok'),
      f.smart_fail ? 'bad' : f.smart_warn ? 'warn' : 'ok'),
    el('a', { class: `pve-kpi dc-kpi-link ${f.alerts ? 'warn' : 'ok'}`, href: '/#/topo/notifications' },
      el('span', { class: 'pve-kpi-lbl' }, t('dc.fleet.alerts')), el('b', {}, String(f.alerts)), el('small', {}, t('dc.fleet.alerts.sub'))));
}

/* ── storage ────────────────────────────────────────────────────────── */
/* One filesystem: where it is shown, and every other place it is mounted ("also mounted at"). One from a server that is not scanned
   is named by its server, with the host it is mounted on. */
function dcMountRow(m, extra) {
  const hostLink = el('a', { href: `/#/topo/details?host=${encodeURIComponent(m.host)}` }, m.host);
  const where = m.server ? [t('dc.remote', { server: m.server }), ' · ', t('dc.via'), ' ', hostLink] : [hostLink];
  const also = (m.also || []).map((a) => (a.host === m.host ? a.mount : `${a.host}:${a.mount}`));
  return el('tr', {},
    el('td', {}, ...where),
    el('td', {}, el('span', { class: 'm' }, m.mount), also.length ? el('div', { class: 'muted small' }, t('dc.also', { list: also.join(', ') })) : null),
    el('td', {}, dcBar(m.used || 0, m.total || 0), ' ', el('span', { class: 'small' }, t('dc.of', { used: fmtBytes(m.used), total: fmtBytes(m.total), pct: dcPct(m.used, m.total) }))),
    el('td', {}, extra));
}
function dcTable(caption, heads, rows) {
  return el('div', { class: 'mw-table-wrap' }, el('table', { class: 'mw-table' }, el('caption', { class: 'dc-cap' }, caption),
    el('thead', {}, el('tr', {}, heads.map((h) => el('th', { scope: 'col' }, h)))), el('tbody', {}, rows)));
}
function dcStorage(d) {
  const s = d.storage;
  if (!s.mounts.length && !s.pools.length) { dcEmpty('dc-storage', t('dc.storage.empty')); return; }
  const p = s.protection, counted = p.protected + p['local-only'] + p.broken + p.unknown;
  const tiles = el('div', { class: 'pve-kpis' },
    dcTile(fmtBytes(s.used), t('dc.storage.used'), t('dc.storage.used.sub', { pct: dcPct(s.used, s.total), total: fmtBytes(s.total) }), dcPct(s.used, s.total) >= 85 ? 'warn' : 'accent'),
    dcTile(fmtBytes(s.free), t('dc.storage.free'), tn('dc.storage.free.sub', s.filesystems ?? s.mounts.length)),
    dcTile(p.protected, t('dc.prot.protected'), t('dc.prot.of', { n: counted }), 'ok'),
    dcTile(p['local-only'], t('dc.prot.local'), t('dc.prot.local.sub'), p['local-only'] ? 'warn' : ''),
    dcTile(p.broken, t('dc.prot.broken'), t('dc.prot.broken.sub'), p.broken ? 'bad' : ''),
    dcTile(p.unknown, t('dc.prot.unknown'), t('dc.prot.unknown.sub')));
  const growing = s.growing.length
    ? dcTable(t('dc.storage.growing'), [t('dc.col.host'), t('dc.col.mount'), t('dc.col.used'), t('dc.col.growth')],
      s.growing.map((m) => dcMountRow(m, t('dc.per_day', { size: fmtBytes(m.growth_per_day) }) + (m.days_left != null ? ` · ${t('dc.days_left', { n: Math.round(m.days_left) })}` : ''))))
    : el('p', { class: 'muted small' }, t('dc.storage.growing.none'));
  const largest = dcTable(t('dc.storage.largest'), [t('dc.col.host'), t('dc.col.mount'), t('dc.col.used'), t('dc.col.free')],
    s.largest.map((m) => dcMountRow(m, fmtBytes(Math.max(0, (m.total || 0) - (m.used || 0))))));
  const pools = s.pools.length
    ? dcTable(t('dc.storage.pools'), [t('dc.col.host'), t('dc.col.pool'), t('dc.col.layout'), t('dc.col.size'), t('dc.col.state')],
      s.pools.map((x) => el('tr', {}, el('td', {}, x.host), el('td', { class: 'm' }, x.name), el('td', {}, [x.type, x.level].filter(Boolean).join(' · ')),
        el('td', {}, x.usable ? fmtBytes(x.usable) : '—'),
        el('td', {}, el('span', { class: x.health === 'broken' ? 'st-failed' : x.state ? 'st-ok' : 'muted' }, x.state || t('dc.unknown'))))))
    : el('p', { class: 'muted small' }, t('dc.storage.pools.none'));
  dcDone('dc-storage', tiles, el('div', { class: 'dc-two' }, largest, growing), pools,
    el('p', { class: 'small' }, el('a', { href: '/#/graph/structure' }, t('dc.storage.more'))));
}

/* ── hardware: a sortable table ─────────────────────────────────────── */
const DC_HW_COLS = [
  ['host', 'dc.col.host', (h) => h.host],
  ['state', 'dc.col.status', (h) => h.state],
  ['os', 'dc.col.os', (h) => h.os || ''],
  ['disk_count', 'dc.col.disks', (h) => h.disk_count],
  ['disk_bytes', 'dc.col.raw', (h) => h.disk_bytes],
  ['smart', 'dc.col.smart', (h) => h.smart.fail * 1000 + h.smart.warn * 10 + (h.smart_collected ? 0 : -1)],
  ['max_temp', 'dc.col.temp', (h) => (h.max_temp == null ? -1 : h.max_temp)],
  ['used', 'dc.col.used', (h) => (h.total ? h.used / h.total : -1)],
  ['last', 'dc.col.scanned', (h) => h.last_scanned_at || 0],
];
function dcSmartText(h) {
  if (!h.smart_collected) return el('span', { class: 'muted' }, t('dc.smart.none'));
  if (h.smart.fail) return el('span', { class: 'st-failed' }, t('dc.smart.fail', { n: h.smart.fail }));
  if (h.smart.warn) return el('span', { class: 'st-warn' }, t('dc.smart.warn', { n: h.smart.warn }));
  return el('span', { class: 'st-ok' }, t('dc.smart.ok'));
}
/* What a host mounts that is not its own storage, so not in its used space: network mounts, and views such as mergerfs over its own disks. */
function dcElsewhere(h) {
  const list = h.elsewhere || [];
  if (!list.length) return null;
  return el('div', { class: 'muted small dc-elsewhere' }, tn('dc.elsewhere', list.length),
    el('ul', {}, list.map((e) => el('li', {}, el('span', { class: 'm' }, e.mount), ' ',
      e.view ? t('dc.elsewhere.view') : t('dc.elsewhere.from', { server: e.counted_on || t('dc.remote', { server: e.server }) })))));
}
function dcHardware(d) {
  if (!d.hosts.length) { dcEmpty('dc-hw', t('dc.hw.empty')); return; }
  const [, , get] = DC_HW_COLS.find(([k]) => k === DC.sort.key) || DC_HW_COLS[0];
  const rows = [...d.hosts].sort((a, b) => { const x = get(a), y = get(b); return (x < y ? -1 : x > y ? 1 : 0) * DC.sort.dir || a.host.localeCompare(b.host); });
  const head = DC_HW_COLS.map(([key, label]) => {
    const on = DC.sort.key === key;
    const b = el('button', { type: 'button', class: 'dc-sort', 'data-sort': key }, t(label), el('span', { 'aria-hidden': 'true' }, on ? (DC.sort.dir > 0 ? ' ▲' : ' ▼') : ''));
    b.addEventListener('click', () => {
      DC.sort = { key, dir: on ? -DC.sort.dir : 1 };
      dcHardware(DC.data);
      dcCard('dc-hw').querySelector(`button[data-sort="${key}"]`)?.focus();
      announce(t(DC.sort.dir > 0 ? 'dc.sorted.up' : 'dc.sorted.down', { col: t(label) }));
    });
    return el('th', { scope: 'col', 'aria-sort': on ? (DC.sort.dir > 0 ? 'ascending' : 'descending') : 'none' }, b);
  });
  const body = rows.map((h) => el('tr', {},
    el('th', { scope: 'row' }, el('a', { href: `/#/topo/details?host=${encodeURIComponent(h.host)}` }, h.host), h.ip ? el('div', { class: 'm' }, h.ip) : null),
    el('td', {}, el('span', { class: DC_STATE[h.state] || '' }, t(`dc.state.${h.state}`))),
    el('td', {}, h.os || '—'),
    el('td', {}, String(h.disk_count), h.disks.length ? el('div', { class: 'm' }, h.disks.map((x) => [x.name, x.model].filter(Boolean).join(' ')).join(', ')) : null),
    el('td', {}, h.disk_bytes ? fmtBytes(h.disk_bytes) : '—'),
    el('td', {}, dcSmartText(h)),
    el('td', {}, h.max_temp == null ? '—' : t('dc.temp', { n: h.max_temp })),
    el('td', {}, h.total ? [dcBar(h.used, h.total), ' ', el('span', { class: 'small' }, `${dcPct(h.used, h.total)}%`)] : '—', dcElsewhere(h)),
    el('td', {}, h.last_scanned_at ? timeEl(h.last_scanned_at) : t('dc.never'))));
  dcDone('dc-hw', el('table', { class: 'mw-table dc-hw' }, el('caption', { class: 'dc-cap' }, t('dc.hw.caption')),
    el('thead', {}, el('tr', {}, head)), el('tbody', {}, body)),
    el('p', { class: 'muted small' }, t('dc.hw.cpu')));
}

/* ── jobs and logs: each from its own route and permission ──────────── */
const DC_OUTCOME = { ok: 'st-ok', failed: 'st-failed', denied: 'st-failed', warn: 'st-warn', running: 'st-running', info: '' };
function dcEntry(e) {
  return el('li', {}, el('div', { class: 'row' }, el('span', { class: DC_OUTCOME[e.outcome] || '' }, t(`dc.outcome.${e.outcome}`)),
    el('b', {}, e.summary || e.action || ''), e.host ? el('span', { class: 'muted small' }, e.host) : null),
  el('span', { class: 'm' }, timeEl(e.ts), ' · ', fmtAgo(e.ts)));
}
async function dcJobs() {
  const parts = [];
  if (!can('logs.view') && !can('deploy.view')) { dcDenied('dc-jobs'); return; }
  dcLoading('dc-jobs');
  try {
    if (can('deploy.view')) {
      const { jobs } = await getJSON('/api/deploy/jobs');
      const failing = jobs.filter((j) => j.last && j.last_ok === false).length, paused = jobs.filter((j) => j.paused).length;
      parts.push(el('div', { class: 'pve-kpis' },
        dcTile(jobs.length, t('dc.jobs.backup'), t('dc.jobs.backup.sub')),
        dcTile(failing, t('dc.jobs.failing'), t('dc.jobs.failing.sub'), failing ? 'bad' : 'ok'),
        dcTile(paused, t('dc.jobs.paused'), t('dc.jobs.paused.sub'), paused ? 'warn' : '')));
    }
    if (can('logs.view')) {
      const runs = await getJSON('/api/log?sources=deploy,scan,task,schedule&limit=40');
      const running = runs.entries.filter((e) => e.outcome === 'running'), failed = runs.entries.filter((e) => e.outcome === 'failed' || e.outcome === 'denied');
      const recent = runs.entries.slice(0, 8);
      parts.push(el('h3', {}, tn('dc.jobs.running', running.length)), running.length ? el('ul', { class: 'list' }, running.slice(0, 5).map(dcEntry)) : el('p', { class: 'muted small' }, t('dc.jobs.running.none')));
      parts.push(el('h3', {}, t('dc.jobs.failed')), failed.length ? el('ul', { class: 'list' }, failed.slice(0, 5).map(dcEntry)) : el('p', { class: 'muted small' }, t('dc.jobs.failed.none')));
      parts.push(el('h3', {}, t('dc.jobs.recent')), recent.length ? el('ul', { class: 'list' }, recent.map(dcEntry)) : el('p', { class: 'muted small' }, t('dc.jobs.recent.none')));
    }
    parts.push(el('p', { class: 'row small' }, el('a', { href: '/#/topo/jobs' }, t('dc.jobs.to_scans')), el('a', { href: '/#/topo/deploy' }, t('dc.jobs.to_deploy')),
      el('a', { href: '/#/topo/schedule' }, t('dc.jobs.to_schedule'))));
    dcDone('dc-jobs', ...parts);
  } catch (err) { dcError('dc-jobs', err, dcJobs); }
}
async function dcLogs() {
  if (!sfFeatureOn('hostlogs')) return;           // turned off in Admin → Features: its card is hidden (data-feature)
  if (!can('hostlogs.view')) { dcDenied('dc-logs'); return; }
  dcLoading('dc-logs');
  try {
    const got = await getJSON('/api/hostlogs?level=err&limit=12');
    const link = el('p', { class: 'small' }, el('a', { href: '/logs' }, t('dc.logs.all')));
    if (!got.entries.length) { dcDone('dc-logs', el('p', { class: 'muted dc-empty' }, t('dc.logs.empty')), link); return; }
    dcDone('dc-logs', el('p', { class: 'muted small' }, t('dc.logs.lede')),
      el('ul', { class: 'list' }, got.entries.map((e) => el('li', {},
        el('div', { class: 'row' }, el('span', { class: 'st-failed' }, e.level), el('a', { href: hlLink(e.host, { q: (e.message || '').slice(0, 60) }) }, e.host),
          e.unit || e.ident ? el('span', { class: 'muted small' }, e.unit || e.ident) : null),
        el('span', { class: 'dc-msg' }, e.message || ''), el('span', { class: 'm' }, timeEl(e.ts), ' · ', fmtAgo(e.ts))))), link);
  } catch (err) { dcError('dc-logs', err, dcLogs); }
}

/* ── locations and notes ────────────────────────────────────────────── */
function dcWhere(loc) {
  const bits = [];
  if (loc.rack) bits.push(t('dc.loc.rack', { rack: loc.rack }));
  if (loc.rack_u) bits.push(t('dc.loc.u', { u: loc.rack_u }));
  return bits.join(' · ');
}
function dcLocations(d) {
  if (!d.hosts.length) { dcEmpty('dc-loc', t('dc.loc.empty')); return; }
  const mayEdit = can('map.edit');
  const groups = new Map();
  for (const h of d.hosts) {
    const loc = h.location;
    const key = loc && (loc.site || loc.room) ? [loc.site || t('dc.loc.nosite'), loc.room || ''].join('\u0000') : '';
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(h);
  }
  const keys = [...groups.keys()].sort((a, b) => (a === '' ? 1 : b === '' ? -1 : a.localeCompare(b)));
  const blocks = keys.map((key) => {
    const [site, room] = key.split('\u0000');
    const title = key === '' ? t('dc.loc.unplaced') : room ? t('dc.loc.site_room', { site, room }) : site;
    const hosts = groups.get(key).sort((a, b) => ((a.location?.rack || '').localeCompare(b.location?.rack || '')) || ((b.location?.rack_u || 0) - (a.location?.rack_u || 0)) || a.host.localeCompare(b.host));
    return el('section', { class: 'dc-site', 'aria-label': title }, el('h3', {}, title, ' ', el('span', { class: 'muted' }, `(${hosts.length})`)),
      el('ul', { class: 'list dc-loc-list' }, hosts.map((h) => {
        const loc = h.location || {};
        return el('li', {}, el('div', { class: 'row' }, el('b', {}, h.host), el('span', { class: DC_STATE[h.state] || '' }, t(`dc.state.${h.state}`)),
          dcWhere(loc) ? el('span', { class: 'muted small' }, dcWhere(loc)) : null,
          mayEdit ? button(loc.updated_at ? t('dc.loc.edit') : t('dc.loc.set'), () => dcEditLocation(h), 'btn sm ghost dc-edit') : null),
        loc.note ? el('p', { class: 'dc-note' }, loc.note) : null,
        loc.updated_at ? el('span', { class: 'm' }, t('dc.loc.by', { who: loc.updated_by || '?', when: fmtTime(loc.updated_at) })) : null);
      })));
  });
  dcDone('dc-loc', ...blocks, mayEdit ? null : el('p', { class: 'muted small' }, t('dc.loc.readonly')));
}

function dcEditLocation(h) {
  const loc = h.location || {};
  const id = `sf-dlg-${++sfSeq}`;
  const field = (name, label, attrs = {}) => el('label', { class: 'field' }, el('span', {}, label),
    el('input', { name, value: loc[name] == null ? '' : String(loc[name]), autocomplete: 'off', ...attrs }));
  const note = el('textarea', { name: 'note', rows: 5, maxlength: 2000 }, loc.note || '');
  const msg = el('p', { class: 'st-failed', role: 'alert', hidden: true });
  const save = el('button', { type: 'submit', class: 'btn pri' }, t('dc.loc.save'));
  const clear = el('button', { type: 'button', class: 'btn danger', hidden: !loc.updated_at }, t('dc.loc.clear'));
  const cancel = el('button', { type: 'button', class: 'btn ghost' }, t('dc.loc.cancel'));
  const form = el('form', { class: 'stack dc-form' }, el('h2', { id }, t('dc.loc.dialog', { host: h.host })),
    el('div', { class: 'row wrap' }, field('site', t('dc.loc.f.site'), { maxlength: 64 }), field('room', t('dc.loc.f.room'), { maxlength: 64 }),
      field('rack', t('dc.loc.f.rack'), { maxlength: 64 }), field('rack_u', t('dc.loc.f.u'), { type: 'number', min: 1, max: 99, inputmode: 'numeric' })),
    el('label', { class: 'field col' }, el('span', {}, t('dc.loc.f.note')), note), msg, el('div', { class: 'row end' }, cancel, clear, save));
  const dlg = sfModal(form, id);
  const done = async (body, verb) => {
    msg.hidden = true;
    try {
      const path = `/api/datacenter/locations/${encodeURIComponent(h.host)}`;
      await api(path, verb === 'DELETE' ? { method: 'DELETE', busy: save } : { ...jsonOpts('PUT', body), busy: save });
      dlg.close();
      announce(verb === 'DELETE' ? t('dc.loc.cleared', { host: h.host }) : t('dc.loc.saved', { host: h.host }));
      await dcLoad();
    } catch (err) { msg.textContent = err.message; msg.hidden = false; }
  };
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const fd = new FormData(form);
    done({ site: fd.get('site'), room: fd.get('room'), rack: fd.get('rack'), rack_u: fd.get('rack_u'), note: fd.get('note') }, 'PUT');
  });
  clear.addEventListener('click', () => done(null, 'DELETE'));
  cancel.addEventListener('click', () => dlg.close());
  form.querySelector('input').focus();
}

/* ── load ───────────────────────────────────────────────────────────── */
async function dcLoad() {
  const fresh = latest('dc');
  ['dc-fleet', 'dc-storage', 'dc-hw', 'dc-loc'].forEach(dcLoading);
  dcJobs();
  dcLogs();
  try {
    const d = await getJSON('/api/datacenter');
    if (!fresh()) return;
    DC.data = d;
    dcFleet(d);
    dcStorage(d);
    dcHardware(d);
    dcLocations(d);
    dcCard('dc-status').textContent = t('dc.as_of', { when: fmtTime(d.now) });
  } catch (err) {
    if (!fresh()) return;
    for (const id of ['dc-fleet', 'dc-storage', 'dc-hw', 'dc-loc']) dcError(id, err, dcLoad);
  }
}

(async function boot() {
  try {
    const me = await getJSON('/api/me');
    setMe(me);
    document.title = sfDocTitle(me.site ? t('dc.doctitle.site', { site: me.site }) : t('dc.doctitle'));
    if (!can('hosts.view')) {
      dcCard('dc-root').replaceChildren(el('p', { class: 'st-failed' }, t('dc.denied.page')));
      return;
    }
    sfOnClick(dcCard('dc-refresh'), dcLoad);
    await dcLoad();
    document.addEventListener('sf:scan', () => dcLoad());
  } catch (err) {
    if (!/Sign in/.test(err.message)) dcCard('dc-root').replaceChildren(el('p', { class: 'st-failed' }, err.message));
  } finally {
    document.documentElement.dataset.routeReady = '1';
  }
})();
