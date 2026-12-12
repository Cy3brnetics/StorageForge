'use strict';
/* Moves tab: plan rsync steps (copy, move, mirror, rsnapshot) between folders on scanned hosts, and backup steps (restic, Borg,
   Kopia), check the plan against the index, and download the script that runs it. Loaded after app.js, topology.js and checks.js. */

const MV = { plans: [], plan: null, hosts: [], result: null, dirty: false, backup: null, secrets: undefined };
sfUnsaved({ id: 'moves', label: 'the move plan you were editing', kept: false, dirty: () => MV.dirty });
const METHOD_HELP = {
  copy: 'Copy the folder. The source is left alone.',
  move: 'Copy, verify, then cut over: the source is renamed to *.migrated-<date> (never deleted) and, on the same host, linked to the new place.',
  mirror: 'Keep a copy in sync on a timer (systemd). Optionally remove files at the destination that are gone from the source.',
  rsnapshot: 'Rotating hard-linked snapshots of the source at the destination, on timers (needs rsnapshot there).',
  git: 'A bare archive of a git repository (git clone --mirror): every branch and tag, refreshed by --run and on a timer after --install.',
  backup: 'Snapshots of the folder in a restic, Borg or Kopia repository, on a timer, with a retention. Deployed as a job only: its repository key comes from the vault.',
  archive: 'Lossless ultra-compressed archive (.tar.zst or .tar.xz + .sha256): compress on the sender (smaller network transfer), the receiver (spares sender CPU), or a remote compression agent host (offloads compression from busy hosts).',
};
const SCHEDULE_PRESETS = { hourly: 'hourly', daily: 'daily (midnight)', '*-*-* 02:30:00': 'daily at 02:30', '*-*-* 00/4:00:00': 'every 4 hours',
  '*-*-* 00/6:00:00': 'every 6 hours', weekly: 'weekly (Monday 00:00)', 'Sun *-*-* 03:00:00': 'Sundays at 03:00', monthly: 'monthly (the 1st)' };
const KEEP_PRESETS = { 'Homelab: 7 days, 4 weeks, 6 months': { hourly: 0, daily: 7, weekly: 4, monthly: 6 },
  'Busy: 24 hours, 7 days, 4 weeks': { hourly: 24, daily: 7, weekly: 4, monthly: 0 },
  'Archive: 14 days, 8 weeks, 24 months': { hourly: 0, daily: 14, weekly: 8, monthly: 24 } };
const blankStep = (src = {}, dst = {}) => ({ method: 'copy', src: { host: src.host || '', path: src.path || '' },
  dst: { host: dst.host || '', path: dst.path || '' }, excludes: [], note: '',
  options: { remote_sudo: true, one_fs: true, link_back: true, checksum: false, delete: false, schedule: 'daily',
             keep: { hourly: 0, daily: 7, weekly: 4, monthly: 6 } } });

async function loadMoves(selectId) {
  const box = $('#movesbox');
  try {
    const [{ plans, backup }, { indexed }] = await Promise.all([getJSON('/api/moves'), getJSON('/api/hosts')]);
    MV.plans = plans; MV.backup = backup || null; MV.hosts = indexed.map((h) => h.hostname).sort();
    if (selectId) MV.plan = await getJSON(`/api/moves/${selectId}`);
  } catch (err) { box.replaceChildren(text('p', err.message, 'st-failed')); return; }
  if (!MV.plan) MV.plan = { name: '', steps: [] };
  renderMoves();
}
async function mvSecrets() {      // the vault's secret names for the key and credential selects, never a value; null without keys.view: typed by hand
  if (MV.secrets !== undefined) return;
  MV.secrets = null;
  if (!can('keys.view')) return;
  try { MV.secrets = ((await getJSON('/api/keys/secrets')).secrets || []).map((x) => x.name); renderMoves(); } catch { MV.secrets = null; }
}
function touch() { MV.dirty = true; MV.result = null; const b = $('#mvsave'); if (b) b.textContent = 'Save*'; }
function renderMoves() {
  const p = MV.plan;
  const planOption = (x) => new Option(`${x.name} (${x.steps})${x.deployed_at ? ` · deployed ${stamp(x.deployed_at)}` : ''}`, x.id);
  const live = MV.plans.filter((x) => x.deployed_at);
  const pick = el('select', { 'aria-label': 'Move plan', onchange: async () => {
    if (MV.dirty && !(await confirmDialog({ title: 'Discard unsaved changes to this plan?', confirm: 'Discard', danger: true }))) { pick.value = p.id || ''; return; }
    MV.dirty = false; MV.result = null; MV.plan = pick.value ? await getJSON(`/api/moves/${pick.value}`) : { name: '', steps: [] }; renderMoves();
  } }, new Option('New plan…', ''), ...MV.plans.filter((x) => !x.deployed_at).map(planOption),
    live.length ? el('optgroup', { label: 'Deployed as jobs' }, ...live.map(planOption)) : '');
  pick.value = p.id || '';
  const name = el('input', { type: 'text', placeholder: 'plan name, e.g. TR01 media to Archie', 'aria-label': 'Plan name',
    onchange: () => { p.name = name.value.trim(); touch(); } }); name.value = p.name || '';
  const steps = el('ol', { class: 'mvsteps' }, ...p.steps.map((s, i) => stepCard(s, i)));
  const res = MV.result;
  const total = res ? el('p', { class: res.crit ? 'st-failed' : res.warn ? 'st-running' : 'st-ok' },
    `${fmtBytes(res.bytes)} in all · about ${eta(res.eta_s)} · ${res.crit} critical · ${res.warn} warning${res.warn === 1 ? '' : 's'}`) : null;
  $('#movesbox').replaceChildren(
    el('div', { class: 'row' }, pick, name),
    p.deployed_at && !MV.dirty ? text('p', `Deployed as jobs on ${stamp(p.deployed_at)}. The Deploy tab shows how they are running; edit the plan and deploy it again to change them.`, 'st-ok small') : '',
    steps,
    el('div', { class: 'row' }, button('+ Add step', () => { p.steps.push(blankStep()); touch(); renderMoves(); }, 'btn sm')),
    total || '',
    el('div', { class: 'row end' },
      p.id ? button('Delete plan', delPlan, 'btn ghost sm danger') : '',
      p.id ? button('Duplicate', copyPlan, 'btn ghost sm') : '',
      p.id ? button('Export JSON', exportPlan, 'btn ghost sm') : '',
      button('Check', checkPlan, 'btn sm'),
      el('button', { id: 'mvsave', type: 'button', class: 'btn sm', onclick: savePlan }, MV.dirty ? 'Save*' : 'Save'),
      button('Download script', downloadScript, 'btn sm'),
      button('Deploy…', deployPlan, 'btn pri sm')),
    el('p', { id: 'mvmsg', class: 'muted', hidden: true }),
    el('details', { class: 'mvhelp' }, el('summary', {}, 'How the script runs'),
      el('p', { class: 'muted' }, 'Copy it to the machine you run storage-setup.sh from. ./plan.sh reports what is there (read-only); '
        + '--dry-run shows what rsync would send; sudo ./plan.sh --run copies, --verify compares, --cutover finishes move steps, '
        + '--install sets up mirror and rsnapshot timers. Each step runs on its destination host: add --host user@host to run it there over SSH. '
        + 'It never deletes, and it stops if a destination mount is not mounted.')));
}
const eta = (s) => s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min` : `${Math.max(1, Math.floor(s / 60))} min`;
function hostSelect(value, onchange) {
  const s = el('select', { onchange: () => onchange(s.value) }, new Option('host…', ''), ...MV.hosts.map((h) => new Option(h, h)));
  s.value = value || '';
  return s;
}
function endEditor(s, side, label, fixedHost) {   // fixedHost: the end is on that host (a backup's repository of this host)
  const end = s[side];
  if (fixedHost !== undefined) end.host = fixedHost;
  const path = el('input', { type: 'text', class: 'mono', placeholder: side === 'src' ? '/mnt/data01/media' : '/mnt/coldStorage/media',
    'aria-label': `${label} path`, onchange: () => { end.path = path.value.trim(); touch(); } });
  path.value = end.path || '';
  const browser = el('div', { class: 'browser', hidden: true });
  const browse = button('Browse', () => {
    if (!end.host) { alertMv('Pick the host first'); return; }
    browser.hidden = !browser.hidden;
    if (!browser.hidden) openBrowser(browser, end.host, end.path || '/', (p) => { end.path = p; path.value = p; touch(); browser.hidden = true; });
  }, 'btn ghost sm');
  return el('div', { class: 'mvend' }, el('span', { class: 'lbl' }, label),
    el('div', { class: 'row' }, fixedHost !== undefined ? text('span', fixedHost || 'the source host', 'mono small')
      : hostSelect(end.host, (h) => { end.host = h; touch(); if (s.method === 'backup') renderMoves(); }), path, browse), browser);
}
function openBrowser(box, host, path, choose) {     // the shared index browser (fsbrowse.js), inline
  box.replaceChildren(fsBrowser({ host, path, onPick: choose }));
}
function stepCard(s, i) {
  const p = MV.plan, o = s.options;
  const method = el('select', { 'aria-label': 'Method', onchange: () => { s.method = method.value; if (s.method === 'backup') bkDefaults(s); touch(); renderMoves(); } },
    ...['copy', 'move', 'mirror', 'rsnapshot', 'git', 'archive', ...(MV.backup ? ['backup'] : [])].map((m) => new Option(m, m)));
  method.value = s.method;
  const opt = (key, label) => { const c = el('input', { type: 'checkbox', onchange: () => { o[key] = c.checked; touch(); } }); c.checked = !!o[key]; return el('label', { class: 'check' }, c, label); };
  const excl = el('textarea', { rows: 2, class: 'mono', placeholder: 'excludes, one per line: *.tmp  .Trash-*  cache/', 'aria-label': 'Excludes',
    onchange: () => { s.excludes = excl.value.split('\n').map((x) => x.trim()).filter(Boolean); touch(); } });
  excl.value = (s.excludes || []).join('\n');
  const backup = s.method === 'backup';
  if (backup) mvSecrets();
  const opts = backup ? el('div', { class: 'opts' }, opt('one_fs', 'stay on one filesystem'))
    : el('div', { class: 'opts' }, opt('remote_sudo', 'sudo on the source host'), opt('one_fs', 'stay on one filesystem'), opt('checksum', 'compare by checksum'));
  if (s.method === 'move') opts.append(opt('link_back', 'leave a symlink at the old path (same host)'));
  if (s.method === 'mirror' && !s.single_file) opts.append(opt('delete', 'delete files gone from the source (--delete-after)'));
  if (['copy', 'move', 'mirror'].includes(s.method)) {
    const wc = el('select', { 'aria-label': 'Wire compression', onchange: () => { o.compress = wc.value || null; touch(); } },
      new Option('off (LAN default)', ''),
      new Option('Zstandard lossless (faster WAN/mesh)', 'zstd'),
      new Option('Maximum lossless (-19 / -9, smallest transfer)', 'max'));
    wc.value = o.compress || '';
    opts.append(el('div', { class: 'row wrap' }, el('label', { class: 'field' }, el('span', {}, 'Wire compression'), wc)));
  }
  if (s.method === 'archive') {
    const cd = el('select', { 'aria-label': 'Lossless compression', onchange: () => {
      const oldSuffix = o.archive_codec === 'xz-extreme' ? '.tar.xz' : '.tar.zst';
      if (s.dst.path === s.src.path + oldSuffix) {
        s.dst.path = s.src.path + (cd.value === 'xz-extreme' ? '.tar.xz' : '.tar.zst');
      }
      o.archive_codec = cd.value; touch(); renderMoves();
    } },
      new Option('Zstandard ultra (-22 --long, .tar.zst — smallest + fast restore)', 'zstd-ultra'),
      new Option('XZ LZMA2 extreme (-9e, .tar.xz — max dictionary ratio)', 'xz-extreme'),
      new Option('Zstandard high (-19, .tar.zst — low RAM)', 'zstd-high'));
    cd.value = o.archive_codec || 'zstd-ultra';
    const co = el('select', { 'aria-label': 'Compress on', onchange: () => { o.compress_on = co.value; touch(); renderMoves(); } },
      new Option('Sender (source host — faster network transfer, spares receiver CPU)', 'source'),
      new Option('Receiver (destination host — spares weak/busy sender CPU & RAM)', 'destination'),
      new Option('Remote compression agent (another host runs the compressor)', 'worker'));
    co.value = o.compress_on || 'source';
    const row = el('div', { class: 'row wrap' },
      el('label', { class: 'field' }, el('span', {}, 'Lossless profile'), cd),
      el('label', { class: 'field' }, el('span', {}, 'Compress on (CPU)'), co));
    opts.append(row);
    if ((o.compress_on || 'source') === 'worker') {
      const clogin = el('input', { type: 'text', class: 'mono', placeholder: 'agent SSH login (optional for script), e.g. root@10.42.0.10',
        'aria-label': 'Compression agent SSH login', onchange: () => { o.compress_login = clogin.value.trim() || null; touch(); } });
      clogin.value = o.compress_login || '';
      opts.append(el('div', { class: 'row wrap' },
        el('label', { class: 'field' }, el('span', {}, 'Compression agent host'), hostSelect(o.compress_host, (h) => { o.compress_host = h; touch(); })),
        clogin));
    } else if (s.src.host && s.src.host === s.dst.host) {
      opts.append(text('p', 'Same-host archive: runs under idle CPU/IO priority here, or pick "Remote compression agent" above to offload compression CPU to another machine.', 'muted small'));
    }
  }
  if (['mirror', 'rsnapshot', 'git', 'backup'].includes(s.method)) {
    const custom = el('input', { type: 'text', class: 'mono', placeholder: 'systemd time, e.g. Mon..Fri 22:00', 'aria-label': 'Custom schedule',
      onchange: () => { o.schedule = custom.value.trim() || 'daily'; touch(); } });
    const sch = el('select', { 'aria-label': 'Schedule', onchange: () => {
      custom.hidden = sch.value !== 'custom';
      if (sch.value !== 'custom') { o.schedule = sch.value; touch(); } else custom.focus();
    } }, ...Object.entries(SCHEDULE_PRESETS).map(([v, l]) => new Option(l, v)), new Option('custom…', 'custom'));
    const known = Object.prototype.hasOwnProperty.call(SCHEDULE_PRESETS, o.schedule || 'daily');
    sch.value = known ? o.schedule || 'daily' : 'custom';
    custom.value = known ? '' : o.schedule; custom.hidden = known;
    opts.append(el('div', { class: 'row wrap' }, el('label', { class: 'field' }, el('span', {}, s.method === 'rsnapshot' ? 'Snapshots' : 'Runs'), sch), custom));
    if (s.method === 'rsnapshot') {
      opts.append(el('div', { class: 'row keep' }, text('span', 'Keep', 'muted'), ...['hourly', 'daily', 'weekly', 'monthly'].map((k) => {
        const n = el('input', { type: 'number', min: 0, max: 999, 'aria-label': `${k} snapshots to keep`, onchange: () => { o.keep[k] = +n.value || 0; touch(); } });
        n.value = (o.keep || {})[k] || 0; return el('label', { class: 'field' }, el('span', {}, k), n);
      })), el('div', { class: 'row wrap' }, text('span', 'Presets:', 'muted small'), ...Object.entries(KEEP_PRESETS).map(([name, k]) =>
        button(name, () => { o.keep = { ...k }; touch(); renderMoves(); }, 'btn ghost sm'))));
    }
  }
  opts.append(jobOptions(s));
  const login = el('input', { type: 'text', placeholder: 'source login (default: its scan user), e.g. root@192.0.2.10', class: 'mono',
    'aria-label': 'Source SSH login', onchange: () => { o.src_login = login.value.trim() || null; touch(); } });
  login.value = o.src_login || '';
  const result = (MV.result && MV.result.steps[i]) || null;
  const done = !MV.dirty && p.progress && p.progress[i];
  const marks = done ? [done.copied && `copied ${done.copied}`, done.cutover && `cut over ${done.cutover}`].filter(Boolean) : [];
  const li = el('li', { class: 'card mvstep' },
    el('div', { class: 'row' }, el('b', {}, `Step ${i + 1}`), method,
      el('span', { class: 'row tools' },
        i ? button('↑', () => { [p.steps[i - 1], p.steps[i]] = [p.steps[i], p.steps[i - 1]]; touch(); renderMoves(); }, 'btn ghost sm') : '',
        i < p.steps.length - 1 ? button('↓', () => { [p.steps[i + 1], p.steps[i]] = [p.steps[i], p.steps[i + 1]]; touch(); renderMoves(); }, 'btn ghost sm') : '',
        button('Remove', () => { p.steps.splice(i, 1); touch(); renderMoves(); }, 'btn ghost sm danger'))),
    text('p', s.single_file ? 'Mirror this file to the exact destination filename on a timer.' : METHOD_HELP[s.method], 'muted small'),
    marks.length ? text('p', `${marks.join(' · ')} (at the last scan of ${s.dst.host})`, 'st-ok small') : '',
    backup ? [endEditor(s, 'src', 'Back up'), bkEditor(s)] : [endEditor(s, 'src', 'From'), endEditor(s, 'dst', 'To')],
    s.only?.length ? el('div', { class: 'muted small' }, text('p', `Only these ${s.only.length} file${s.only.length === 1 ? '' : 's'} from that folder:`), sfMoreList(s.only, (f) => el('li', { class: 'mono' }, f), { limit: 8, label: 'files', tag: 'ul' })) : null,
    el('details', {}, el('summary', {}, 'Options'), opts, excl, !backup && s.src.host && s.dst.host && s.src.host !== s.dst.host ? login : ''),
    result ? el('ul', { class: 'mvcheck' }, ...result.items.map((it) => el('li', { class: `lv-${it.level}` }, it.text,
      it.fix && it.fix.toolbox && can('plans.edit') ? [' ', button(`Install ${(MV.backup?.labels || {})[it.fix.toolbox] || it.fix.toolbox} on ${it.fix.host} from the Toolbox`, () => mvToolbox(it.fix), 'btn ghost sm mvfix')] : ''))) : '');
  const redo = (fn) => () => { fn(); touch(); renderMoves(); };
  li._menu = () => [{ heading: `Step ${i + 1} · ${s.method}${s.src.path ? ' · ' + s.src.path : ''}` },
    { label: 'Move up', disabled: !i, run: redo(() => { [p.steps[i - 1], p.steps[i]] = [p.steps[i], p.steps[i - 1]]; }) },
    { label: 'Move down', disabled: i === p.steps.length - 1, run: redo(() => { [p.steps[i + 1], p.steps[i]] = [p.steps[i], p.steps[i + 1]]; }) },
    { label: 'Duplicate', run: redo(() => { p.steps.splice(i + 1, 0, structuredClone(s)); }) },
    { label: 'Swap source and destination', run: redo(() => { [s.src, s.dst] = [s.dst, s.src]; }) },
    s.src.host && s.src.path ? { label: 'Browse the source folder', run: () => browseFolders(s.src.host, s.src.path, mountFor(s.src.host, s.src.path)) } : null,
    '-', { label: 'Remove', danger: true, run: redo(() => { p.steps.splice(i, 1); }) }];
  return li;
}
/* a backup step: the tool, the repository (three kinds, each greyed with its reason where the tool cannot), the key, retention, check */
function bkDefaults(s) {
  const o = s.options;
  o.tool = o.tool || 'restic'; o.repo_kind = o.repo_kind || 'local'; o.key_mode = o.key_mode || 'file';
  o.prune = o.prune || 'with-retention'; o.check = o.check || 'weekly';
  if (!s.dst.host && o.repo_kind === 'local') s.dst.host = s.src.host;
}
function bkKindWhy(tool, kind) {
  const F = MV.backup;
  return kind === 'backend' && !(F.backends[tool] || []).length ? F.why.borg_backend : '';
}
function bkSentence(keep) {        // the live sentence under the retention boxes: retention is deleting
  const F = MV.backup;
  const kept = F.keep.filter((k) => +(keep || {})[k]).map((k) => `${keep[k]} ${k}`);
  if (!kept.length) return 'Keeps every snapshot: the repository only grows.';
  return `Keeps the ${kept.join(', ')}: older snapshots are deleted at each run.`;
}
function bkEditor(s) {
  const F = MV.backup, o = s.options;
  bkDefaults(s);
  const redo = () => { touch(); renderMoves(); };
  const field = (label, input, hint) => el('label', { class: 'field' }, el('span', {}, label), input, hint ? text('small', hint, 'muted') : '');
  const select = (label, value, options, set) => {
    const c = el('select', { 'aria-label': label, onchange: () => set(c.value) }, ...options.map(([v, t]) => new Option(t, v)));
    c.value = value ?? ''; return c;
  };
  const secretPick = (label, value, set) => {      // a vault secret's name: a select of the vault's names, or typed without keys.view
    if (!Array.isArray(MV.secrets)) {
      const i = el('input', { type: 'text', class: 'mono', 'aria-label': label, placeholder: 'vault secret name', onchange: () => set(i.value.trim()) });
      i.value = value || ''; return i;
    }
    const names = MV.secrets.includes(value) || !value ? MV.secrets : [value, ...MV.secrets];
    return select(label, value, [['', 'vault secret…'], ...names.map((n) => [n, n])], set);
  };
  const tool = select('Backup tool', o.tool, F.tools.map((t) => [t, F.labels[t]]), (v) => {
    o.tool = v;
    if (bkKindWhy(v, o.repo_kind)) o.repo_kind = 'local';
    if (o.backend && !(F.backends[v] || []).includes(o.backend)) o.backend = null;
    if (o.compression && !(F.compression[v] || []).includes(o.compression)) o.compression = null;
    if (v === 'kopia') { o.append_only = false; o.bwlimit = null; o.bwlimit_night = null; }
    redo();
  });
  const kinds = [['local', 'This host', 'A folder on the host backed up. It dies with that host: keep another copy elsewhere.'],
    ['host', 'Another managed host', 'A folder of another host, reached through a job key that opens only the tool\'s server in that folder.'],
    ['backend', 'A storage service', 'S3, B2, Azure, Google Cloud Storage, a REST server or an rclone remote, with credentials from the vault.']];
  const cards = el('div', { class: 'bkkinds', role: 'radiogroup', 'aria-label': 'Repository' }, ...kinds.map(([k, title, sub]) => {
    const why = bkKindWhy(o.tool, k), on = o.repo_kind === k;
    return el('button', { type: 'button', role: 'radio', class: `bkkind${on ? ' on' : ''}`, 'aria-checked': String(on), disabled: !!why, 'data-kind': k,
      onclick: () => { o.repo_kind = k; if (k === 'local') s.dst = { host: s.src.host, path: s.dst.path || '' }; if (k === 'backend') s.dst = { host: s.src.host }; if (k !== 'host') o.append_only = false; redo(); } },
    el('b', {}, title), text('span', why || sub, 'muted small'));
  }));
  const where = [];
  if (o.repo_kind === 'local') where.push(endEditor(s, 'dst', 'Repository folder', s.src.host || ''));
  else if (o.repo_kind === 'host') where.push(endEditor(s, 'dst', 'Repository host and folder'));
  else {
    const backends = F.backends[o.tool] || [];
    const addr = el('input', { type: 'text', class: 'mono', 'aria-label': 'Backend address', placeholder: o.backend === 'rest' || o.backend === 'webdav' ? 'https://rest.example.org/photos'
      : o.backend === 'rclone' ? 'remote:path' : o.backend === 's3' ? 's3.amazonaws.com/bucket/prefix' : 'bucket:prefix', onchange: () => { o.backend_where = addr.value.trim() || null; touch(); } });
    addr.value = o.backend_where || '';
    const names = F.credentials[`${o.tool}:${o.backend}`] || [];
    const creds = (o.credentials = o.credentials || []);
    const off = el('input', { type: 'checkbox', onchange: () => { o.offsite = off.checked; touch(); } }); off.checked = o.offsite !== false;
    where.push(el('div', { class: 'row wrap' },
      field('Service', select('Backend', o.backend, [['', 'choose…'], ...backends.map((b) => [b, b])], (v) => { o.backend = v || null; o.credentials = []; redo(); })),
      field('Address, without any password', addr)),
    el('div', { class: 'stack bkcreds' }, text('span', 'Credentials, each from a vault secret', 'lbl'),
      ...creds.map((c, n) => el('div', { class: 'row' },
        select('Variable', c.env, [['', 'variable…'], ...names.map((x) => [x, x])], (v) => { c.env = v; touch(); }),
        secretPick(`Vault secret for ${c.env || 'this variable'}`, c.secret, (v) => { c.secret = v; touch(); }),
        button('Remove', () => { creds.splice(n, 1); redo(); }, 'btn ghost sm'))),
      o.backend && creds.length < F.max_credentials ? button('+ Credential', () => { creds.push({ env: names[creds.length] || '', secret: '' }); redo(); }, 'btn ghost sm') : ''),
    el('label', { class: 'check' }, off, 'Counts as off site (untick for a store on this network, such as a MinIO here)'));
  }
  const runWarning = F.run_warning.replace('{host}', s.src.host || 'the host');
  const mode = (value, label) => {
    const r = el('input', { type: 'radio', name: `bkmode-${s.id || ''}-${MV.plan.steps.indexOf(s)}`, value, onchange: () => { o.key_mode = value; redo(); } });
    r.checked = (o.key_mode || 'file') === value; return el('label', { class: 'check' }, r, label);
  };
  const keep = el('div', { class: 'row keep wrap' }, text('span', 'Keep', 'muted'), ...F.keep.map((k) => {
    const n = el('input', { type: 'number', min: 0, max: F.keep_max, 'aria-label': `${k} snapshots to keep`,
      onchange: () => { o.keep = { ...(o.keep || {}), [k]: Math.max(0, Math.min(+n.value || 0, F.keep_max)) }; touch(); sentence.textContent = bkSentence(o.keep); } });
    n.value = (o.keep || {})[k] || 0; return el('label', { class: 'field' }, el('span', {}, k), n);
  }));
  const sentence = text('p', bkSentence(o.keep), 'small bksentence');
  const pct = el('input', { type: 'number', min: 0, max: 100, size: 4, 'aria-label': 'Share of the data the check reads', onchange: () => { o.check_data = Math.max(0, Math.min(+pct.value || 0, 100)); touch(); } });
  pct.value = o.check_data || 0;
  const append = el('input', { type: 'checkbox', onchange: () => { o.append_only = append.checked; touch(); } }); append.checked = !!o.append_only;
  return el('div', { class: 'stack bkstep' },
    el('div', { class: 'row wrap' }, field('Tool', tool)),
    text('span', 'Repository', 'lbl'), cards, ...where,
    // a backup taken over (BK-13): its key may stay in the host's own root-only password file, which StorageForge never reads
    o.takeover ? text('p', `Takes over ${o.takeover} on ${s.src.host || 'its host'}: the apply backs up its config, comments out its cron lines or disables its timer, and deletes nothing. Removing this step does not bring it back: Give back on the Jobs page does.`, 'small muted') : '',
    o.key_file ? el('div', { class: 'row wrap' }, text('p', `The repository key stays in ${o.key_file}, ${s.src.host || 'the host'}'s own root-only password file, which the controller never reads.`, 'small'),
      button('Use a vault secret instead', () => { delete o.key_file; redo(); }, 'btn ghost sm')) :
    el('div', { class: 'row wrap' }, field('Repository key', secretPick('Repository key', o.key_secret, (v) => { o.key_secret = v; touch(); })),
      el('a', { href: '/admin#/keys', target: '_blank', rel: 'noopener', class: 'btn ghost sm' }, 'Make one'),
      Array.isArray(MV.secrets) ? button('Reload the list', () => { MV.secrets = undefined; mvSecrets(); }, 'btn ghost sm') : ''),
    o.key_file ? '' : el('div', { class: 'stack' }, mode('file', 'Kept on the host in a root-only file (default): backups keep running when the controller is down'),
      mode('run', 'Released at each run, never kept on the host'),
      text('p', runWarning, `small bkrun ${o.key_mode === 'run' ? 'st-running' : 'muted'}`),
      o.key_mode === 'run' ? text('p', 'The controller starts it on its schedule: hourly, daily, weekly, monthly or a five-field cron expression such as 30 2 * * *, read in UTC. Each scheduled run acts as whoever deploys this plan, and the job stops with an alert when that person can no longer deploy.', 'small muted bkrunwhen') : ''),
    keep, sentence,
    el('div', { class: 'row wrap' },
      field('Give the space back', select('Give the space back', o.prune, [['with-retention', 'with each retention'], ['weekly', 'weekly']], (v) => { o.prune = v; touch(); })),
      field('Check the repository', select('Check the repository', o.check, F.checks.map((c) => [c, c]), (v) => { o.check = v; touch(); })),
      field('Data the check reads (%)', pct),
      field('Compression', select('Compression', o.compression, [['', 'the tool\'s default'], ...(F.compression[o.tool] || []).map((c) => [c, c])], (v) => { o.compression = v || null; touch(); }))),
    o.repo_kind === 'host' && o.tool !== 'kopia' ? el('label', { class: 'check' }, append, 'Append-only: this host cannot delete its own backups; retention runs on the repository host') : '');
}
async function mvToolbox(fix) {   // a check's fix: the Toolbox's install of a backup tool, saved as a change plan. Nothing runs until it is deployed there
  try {
    const got = await (await postJSON('/api/toolbox/stage', { host: fix.host, tool: fix.toolbox })).json();
    const m = $('#mvmsg'); m.hidden = false; m.className = 'st-ok';
    m.replaceChildren(`${(MV.backup?.labels || {})[fix.toolbox] || fix.toolbox} on ${fix.host}: saved as the change plan #${got.plan_id}. Nothing has run: check and deploy it from Changes. `,
      button('Open it in Changes', () => { showTab('changes'); loadChanges(got.plan_id); }, 'btn ghost sm'));
  } catch (err) { alertMv(err.message); }
}
/* what only deployed jobs use: run window, day/night bandwidth, pre/post commands, btrfs snapshot first, verify */
function jobOptions(s) {
  const o = s.options;
  const line = (key, label, placeholder, attrs = {}) => {
    const i = el('input', { type: 'text', class: 'mono', placeholder, 'aria-label': label, ...attrs,
      onchange: () => { o[key] = i.value.trim() || null; touch(); } });
    i.value = o[key] ?? ''; return el('label', { class: 'field' }, el('span', {}, label), i);
  };
  const cmds = (key, label, placeholder) => {
    const t = el('textarea', { rows: 2, class: 'mono', placeholder, 'aria-label': label,
      onchange: () => { o[key] = t.value.split('\n').map((x) => x.trim()).filter(Boolean); touch(); } });
    t.value = (o[key] || []).join('\n'); return el('label', { class: 'field col' }, el('span', {}, label), t);
  };
  const snap = el('input', { type: 'checkbox', onchange: () => { o.snapshot = snap.checked; touch(); } }); snap.checked = !!o.snapshot;
  const verify = el('select', { 'aria-label': 'Checksum verify', onchange: () => { o.verify = verify.value || null; touch(); } },
    new Option('on demand', ''), new Option('weekly', 'weekly'), new Option('monthly', 'monthly'));
  verify.value = o.verify || '';
  const check = (key, label) => {
    const c = el('input', { type: 'checkbox', onchange: () => { o[key] = c.checked; touch(); } }); c.checked = !!o[key];
    return el('label', { class: 'check' }, c, label);
  };
  const pick = (key, label, options) => {
    const c = el('select', { 'aria-label': label, onchange: () => { o[key] = c.value || null; touch(); } }, ...options.map(([v, t]) => new Option(t, v)));
    c.value = o[key] || ''; return el('label', { class: 'field' }, el('span', {}, label), c);
  };
  const routes = el('textarea', { rows: 3, class: 'mono', 'aria-label': 'Routes to the source', placeholder: 'lan 192.168.1.20\nmesh 100.64.0.20 tailscale0',
    onchange: () => {
      o.routes = routes.value.split('\n').map((x) => x.trim().split(/\s+/)).filter((w) => w[0]).map(([via, address, iface]) => ({ via, address, iface: iface || null }));
      touch();
    } });
  routes.value = (o.routes || []).map((r) => [r.via, r.address, r.iface].filter(Boolean).join(' ')).join('\n');
  const suggest = button('Suggest from Docker', async () => {
    if (!s.src.host || !s.src.path) return;
    try {
      const { usage } = await getJSON(`/api/docker/usage?host=${encodeURIComponent(s.src.host)}&path=${encodeURIComponent(s.src.path)}`);
      const stacks = [...new Set(usage.filter((u) => u.stack).map((u) => u.stack))];
      if (!stacks.length) { alertMv(`No compose stack on ${s.src.host} uses ${s.src.path}.`, 'muted'); return; }
      o.pre = stacks.map((x) => `docker compose -p ${x} stop`); o.post = stacks.map((x) => `docker compose -p ${x} start`);
      touch(); renderMoves();
    } catch (err) { alertMv(err.message); }
  }, 'btn ghost sm');
  if (s.method === 'backup') {       // a backup runs on the host it backs up: no transfer engine, dedup or verify of its own (the check above is its verify)
    const isKopia = o.tool === 'kopia';
    return el('details', { class: 'jobopts' }, el('summary', {}, 'When deployed as a job'),
      el('div', { class: 'row wrap' }, line('window', 'Only run between', '01:00-06:00', { size: 12 }),
        ...(isKopia ? [] : [
          line('bwlimit', 'Upload limit by day (KB/s)', 'unlimited', { size: 9, inputmode: 'numeric' }),
          line('bwlimit_night', 'by night (KB/s)', 'unlimited', { size: 9, inputmode: 'numeric' }),
          line('night', 'Night is', '22:00-07:00', { size: 12 }),
        ])),
      cmds('pre', 'Before each run (one command per line, as root)', 'docker compose -p immich stop'),
      cmds('post', 'After it (also when the run fails)', 'docker compose -p immich start'),
      el('div', { class: 'row wrap' }, suggest, el('label', { class: 'check' }, snap, 'Back up a btrfs snapshot of the folder (stops the stack only for the snapshot)')),
      s.options.repo_kind === 'host' ? el('label', { class: 'field col' }, el('span', {}, 'Routes to the repository host, tried in order, each "lan|mesh address [interface]". Empty: the scanned address'), routes) : '');
  }
  return el('details', { class: 'jobopts' }, el('summary', {}, 'When deployed as a job'),
    text('p', 'Used when this step is deployed from the Deploy tab (the downloaded script ignores them).', 'muted small'),
    el('div', { class: 'row wrap' }, line('window', 'Only run between', '01:00-06:00', { size: 12 }),
      line('bwlimit', 'Bandwidth by day (KB/s)', 'unlimited', { size: 9, inputmode: 'numeric' }),
      line('bwlimit_night', 'by night (KB/s)', 'unlimited', { size: 9, inputmode: 'numeric' }),
      line('night', 'Night is', '22:00-07:00', { size: 12 })),
    cmds('pre', 'Before each run, on the source (one command per line, as root)', 'docker compose -p immich stop'),
    cmds('post', 'After it (also when the run fails)', 'docker compose -p immich start'),
    el('div', { class: 'row wrap' }, suggest,
      el('label', { class: 'check' }, snap, 'Copy from a btrfs snapshot of the source (stops the stack only for the snapshot)'),
      el('label', { class: 'field' }, el('span', {}, 'Checksum verify'), verify)),
    el('label', { class: 'field col' }, el('span', {}, 'Routes to the source, tried in order, each "lan|mesh address [interface]". A bandwidth limit applies on mesh only. Empty: the scanned address'), routes),
    el('div', { class: 'row wrap' }, pick('transport', 'Transfer with', [['', 'rsync'], ['btrfs', 'btrfs send'], ['zfs', 'zfs send']]),
      check('dedup', 'Make files already at the destination from local data'), check('dedup_hardlink', 'allow hard links for dedup'),
      pick('hash', 'Hash', [['', 'SHA-256'], ['blake3', 'BLAKE3']])),
    el('div', { class: 'row wrap' }, check('preflight', 'Check room to receive first (data and metadata)'),
      line('reserve_gb', 'Keep free (GiB)', '1', { size: 5, inputmode: 'numeric' }),
      pick('extent_dedup', 'duperemove the destination', [['', 'never'], ['weekly', 'weekly'], ['monthly', 'monthly']])));
}
function alertMv(msg, cls = 'st-failed') { const m = $('#mvmsg'); m.hidden = false; m.textContent = msg; m.className = cls; }
async function checkPlan() {
  try {
    MV.result = await (await postJSON('/api/moves/check', MV.plan)).json();
    renderMoves();
  } catch (err) { alertMv(err.message); }
}
async function savePlan() {
  const p = MV.plan;
  try {
    const r = p.id
      ? await (await api(`/api/moves/${p.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(p) })).json()
      : await (await postJSON('/api/moves', p)).json();
    MV.dirty = false;
    await loadMoves(r.id);
    alertMv('Saved.', 'st-ok');
    return r.id;
  } catch (err) { alertMv(err.message); return null; }
}
async function copyPlan() {
  if (MV.dirty && !(await confirmDialog({ title: 'Copy the saved plan?', body: 'The copy is made from the saved plan, without your unsaved changes.', confirm: 'Copy' }))) return;
  try {
    const copy = await (await api(`/api/moves/${MV.plan.id}/copy`, { method: 'POST' })).json();
    MV.dirty = false; MV.result = null;
    await loadMoves(copy.id);
  } catch (err) { notify(err.message, 'error'); }
}
function exportPlan() {   // the same shape `storageforge-index moves import` reads
  const { name, steps } = MV.plan;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify({ name, steps }, null, 2)], { type: 'application/json' }));
  a.download = `${(name || 'move-plan').replace(/[^\w.-]+/g, '-')}.json`;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
async function downloadScript() {
  const id = MV.dirty || !MV.plan.id ? await savePlan() : MV.plan.id;
  if (!id) return;
  try {
    const res = await api(`/api/moves/${id}/script`);
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = (res.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/)?.[1] || 'move.sh';
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    alertMv(`Downloaded ${a.download}. Make it executable (chmod +x) and start with ./${a.download} for the read-only report.`, 'st-ok');
  } catch (err) { alertMv(err.message); }
}
async function deployPlan() {   // the Deploy tab runs the read-only report on every host first
  const id = MV.dirty || !MV.plan.id ? await savePlan() : MV.plan.id;
  if (id) startDeploy('jobs', id, 'report', `move plan "${MV.plan.name}"`);
}
async function delPlan() {
  if (!(await confirmDialog({ title: `Delete the plan “${MV.plan.name}”?`, body: 'Scripts you downloaded keep working.', confirm: 'Delete plan', danger: true, typed: MV.plan.name }))) return;
  try { await api(`/api/moves/${MV.plan.id}`, { method: 'DELETE' }); MV.plan = null; MV.dirty = false; loadMoves(); }
  catch (err) { alertMv(err.message); }
}
/* from the topology: start a step at a mount point */
function moveFrom(host, path) {
  if (!MV.plan) MV.plan = { name: '', steps: [] };
  MV.plan.steps.push(blankStep({ host, path })); MV.dirty = true; MV.result = null;
  showTab('moves');
}
function archiveFrom(host, path, compressOn = 'source') {
  if (!MV.plan) MV.plan = { name: '', steps: [] };
  const dstHost = compressOn === 'worker' ? host : '';
  const step = blankStep({ host, path }, { host: dstHost, path: `${path}.tar.zst` });
  step.method = 'archive';
  step.options.archive_codec = 'zstd-ultra';
  step.options.compress_on = compressOn;
  MV.plan.steps.push(step); MV.dirty = true; MV.result = null;
  showTab('moves');
}
