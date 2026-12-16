'use strict';
/* Share wizard: pick the folder on the server from the index, choose NFS or SMB and who may use it, pick where each
   client mounts it (seeing that client's own mounts), then check it all on the server and save it into the host's
   design. Deploying is the existing shares deploy (Deploy tab). Loaded after app.js, topology.js and fsbrowse.js. */

const SW = { dlg: null, timer: 0, req: 0 };
const SW_STEPS = ['Folder', 'Access', 'Clients', 'Review'];
const SM = { dlg: null, req: 0, checks: new Map(), pending: new Set(), error: '', old: new Map(), sel: new Map(), access: null };
// the share itself, not its place in a list: the topology's list is the scan merged with the design
const swWas = (e) => (e ? { protocol: e.protocol || e.proto, name: e.name, path: e.path } : null);

async function openShareWizard({ host = '', path = '', index = null, share = null, takeover = false } = {}) {
  SW.oldFor = null; SW.oldLoading = null;            // ask again whether its old shares can go (swRemoveOldButton)
  let hostsList = [];
  try { hostsList = (await getJSON('/api/hosts')).indexed; } catch (err) { notify(err.message, 'error'); return false; }
  if (host && !hostsList.some((h) => h.hostname === host)) return false;      // a planned host: nothing to browse
  if (!SW.protocols) {             // the protocols beyond NFS and SMB, each with the fields it asks for (netshares.py), plus SMB option fields
    try {
      const pd = await getJSON('/api/shares/protocols');
      SW.protocols = pd.protocols || [];
      SW.smb = pd.smb || { fields: [], mount_fields: [] };
    } catch { SW.protocols = []; SW.smb = { fields: [], mount_fields: [] }; }
  }
  if (SW.secrets === undefined) {  // vault secret names only (never display per-host delivery info); null on 403 -> text box fallback
    try {
      const sd = await getJSON('/api/keys/secrets');
      SW.secrets = (sd.secrets || []).map((x) => x.name).filter(Boolean);
    } catch { SW.secrets = null; }
  }
  const e = share || {};
  const isSmb = /^(SMB|CIFS)/i.test(e.protocol || e.proto || '');
  const drv = swDriver(e.protocol || e.proto);
  Object.assign(SW, {
    step: share ? 1 : 0, hosts: hostsList, index: takeover ? null : index, scanIndex: takeover ? index : null, share, takeover: !!(takeover && share), saved: null, check: null, here: null, anyway: false, checking: false, busy: false, touched: false,
    s: { host: host || (hostsList[0] || {}).hostname || '', path: e.path || path || '', proto: drv ? drv.key : isSmb ? 'SMB' : 'NFS',
         settings: { ...(e.settings || {}) },
         version: isSmb ? 'SMB3' : (/^NFS/i.test(e.protocol || '') ? e.protocol : 'NFSv4.2'), name: e.name || '',
         rules: (e.rules && e.rules.length ? e.rules : e.clients && !isSmb ? [{ clients: e.clients, options: e.options || NFS_PRESETS['read-write'] }] : [])
           .map((r) => ({ ...r })),
         users: isSmb || drv ? e.clients || '' : '', readonly: isSmb && /\bro\b/.test(e.options || ''),
         smb: isSmb && e.smb ? { ...e.smb } : null, mounts: (e.mounts || []).map((m) => ({ ...m, settings: { ...(m.settings || {}) } })) },
  });
  if (SW.dlg) SW.dlg.remove();
  SW.dlg = el('dialog', { class: 'swdlg', 'aria-label': 'Share wizard' });
  SW.dlg.addEventListener('cancel', (ev) => { ev.preventDefault(); swLeave(); });
  SW.dlg.addEventListener('input', () => { SW.touched = true; });          // typing counts before the field is left: entry() only reports on change
  document.body.append(SW.dlg);
  SW.dlg.showModal();
  swRender();
  swValidate();
  return true;
}
/* Escape in the wizard asks before it throws away a share that was edited and not saved (UX-41). Past the first step,
   with something changed: the folder pick alone costs nothing to redo. The Close button is a deliberate click and closes. */
function swLeave() {
  if (!SW.dlg) return;
  if (!(SW.step > 0 && SW.touched && !SW.saved)) { closeShareWizard(); return; }
  if (SW.dlg.querySelector('.swdiscard')) return;
  const keep = button('Keep editing', () => ask.remove(), 'btn sm');
  const ask = el('div', { class: 'swdiscard row', role: 'alertdialog', 'aria-label': 'Discard what you entered?' },
    text('span', 'Discard what you entered? The share is not saved.'), el('span', { class: 'grow' }), keep, button('Discard', closeShareWizard, 'btn danger sm'));
  SW.dlg.prepend(ask);
  keep.focus();
}
function closeShareWizard() { if (SW.dlg) { SW.dlg.close(); SW.dlg.remove(); SW.dlg = null; } if (SM.dlg) smRender(); }

function swDriver(p) { return (SW.protocols || []).find((d) => d.key === String(p || '').toUpperCase()) || null; }
/* One setting of a driver or SMB share, drawn from its field description: handles bool, choice, secret, path, hosts, int, text. */
function swField(f, obj, onChange, hostCtx = '') {
  const raw = obj[f.name] ?? f.default ?? '';
  const v = Array.isArray(raw) ? raw.join(' ') : raw;
  const set = (x) => { obj[f.name] = x; onChange(); };
  let input;
  if (f.kind === 'bool') {
    const chk = check(f.label, !!v, set);
    return f.help ? el('div', { class: 'stack' }, chk, text('span', f.help, 'muted small')) : chk;
  }
  if (f.kind === 'choice') {
    input = choice(f.options, v !== '' ? v : f.options[0], set);
  } else if (f.kind === 'secret' && Array.isArray(SW.secrets)) {
    const sel = el('select', { class: 'mono', onchange: () => set(sel.value) },
      new Option(f.required ? 'choose a vault secret…' : 'none', ''),
      ...SW.secrets.map((nm) => new Option(nm, nm)),
      ...(v && !SW.secrets.includes(String(v)) ? [new Option(`${v} (not in vault)`, String(v))] : []));
    sel.value = String(v);
    input = sel;
  } else if (f.kind === 'path') {
    const inp = entry(String(v), set, { placeholder: f.placeholder || '', class: 'mono' });
    const br = button('Browse…', async () => {
      const h = hostCtx || SW.s.host;
      const p = await pickPath(h, inp.value ? dirOf(inp.value) : '/', { pick: 'folder', title: `${f.label} on ${h}` });
      if (p) { inp.value = p; set(p); }
    }, 'btn ghost sm');
    input = el('div', { class: 'row' }, inp, br);
  } else if (f.kind === 'hosts') {
    const inp = entry(String(v), set, { placeholder: f.placeholder || '', class: 'mono' });
    const chipsBox = el('div', { class: 'row wrap' });
    const drawChips = () => {
      const cur = new Set(String(inp.value || '').split(/\s+/).filter(Boolean));
      const avail = (SW.hosts || []).filter((h) => h.hostname !== SW.s.host);
      chipsBox.replaceChildren(...avail.map((h) => button(h.hostname, () => {
        if (cur.has(h.hostname)) cur.delete(h.hostname); else cur.add(h.hostname);
        inp.value = [...cur].join(' ');
        set(inp.value);
        drawChips();
      }, cur.has(h.hostname) ? 'chip pri' : 'chip')));
    };
    drawChips();
    input = el('div', { class: 'stack' }, inp, chipsBox);
  } else {
    input = entry(String(v), (x) => set(f.kind === 'int' ? (x === '' ? '' : Number(x)) : x), { placeholder: f.placeholder || '', class: f.kind === 'text' ? '' : 'mono' });
  }
  const box = field(f.label + (f.required ? '' : ' (optional)'), input);
  return f.help ? el('div', { class: 'stack' }, box, text('span', f.help, 'muted small')) : box;
}
function swMountOut(m, withSettings) {
  const out = { host: m.host, path: m.path };
  if (m.options && String(m.options).trim()) out.options = String(m.options).trim();
  if (m.idle_min !== '' && m.idle_min != null && Number(m.idle_min) > 0) out.idle_min = Number(m.idle_min);
  if (m.automount === false) out.automount = false;
  if (withSettings && m.settings) {
    const st = Object.fromEntries(Object.entries(m.settings).filter(([, val]) => val !== '' && val != null));
    if (Object.keys(st).length) out.settings = st;
  }
  return out;
}
function swExport() {
  const s = SW.s;
  const name = s.name || (s.path.split('/').pop() || 'share');
  const drv = swDriver(s.proto);
  if (drv) {
    return { protocol: drv.key, name, path: s.path, clients: s.users, settings: s.settings,
             mounts: s.mounts.filter((m) => m.host).map((m) => swMountOut(m, true)) };
  }
  return s.proto === 'NFS'
    ? { protocol: s.version, name, path: s.path, rules: s.rules.filter((r) => r.clients.trim()), mounts: s.mounts.filter((m) => m.host).map((m) => swMountOut(m, false)) }
    : { protocol: 'SMB3', name, path: s.path, clients: s.users, options: s.readonly ? 'ro' : '',
        mounts: s.mounts.filter((m) => m.host).map((m) => swMountOut(m, true)), ...(s.smb ? { smb: s.smb } : {}) };
}
function swChanged(ms = 350) { SW.touched = true; SW.saved = null; SW.checking = true; clearTimeout(SW.timer); SW.timer = setTimeout(swValidate, ms); swRenderChecks(); }
async function swValidate() {
  const s = SW.s;
  clearTimeout(SW.timer);
  if (!s.host || !s.path) { SW.check = null; SW.checking = false; swRenderChecks(); return; }
  const n = ++SW.req;
  SW.checking = true;
  try {
    const r = await (await postJSON('/api/shares/validate', { host: s.host, export: swExport(), index: SW.index, was: swWas(SW.share), takeover: SW.takeover })).json();
    if (n === SW.req) SW.check = r;
  } catch (err) { if (n === SW.req) SW.check = { error: err.message, items: [], crit: 1, warn: 0 }; }
  if (n !== SW.req) return;                       // a newer check is on its way and will draw
  SW.checking = false;
  swRenderChecks();
  if (SW.step === 2) swRenderStep(false);         // per-client results sit next to each client
}
async function swPick(p) {                        // choosing the folder is the whole step: go on to who may use it
  const s = SW.s;
  const auto = !s.name || s.name === (s.path.split('/').pop() || 'share');     // a name the last folder gave it follows the folder
  s.path = p;
  if (auto) s.name = p.split('/').pop() || 'share';
  try { SW.here = await getJSON(`/api/fs/browse?host=${encodeURIComponent(s.host)}&path=${encodeURIComponent(p)}`); }   // what is mounted inside it, for its rules
  catch { SW.here = null; }
  if (!SW.dlg) return;
  SW.step = 1;
  swRender();
  swChanged(0);
}

function swRender() {
  const s = SW.s;
  const nav = el('ol', { class: 'swsteps' }, ...SW_STEPS.map((t, i) => el('li', { class: i === SW.step ? 'cur' : i < SW.step ? 'done' : '' },
    el('button', { type: 'button', disabled: i > 0 && !s.path, onclick: () => { SW.step = i; swRender(); } }, text('b', String(i + 1)), t))));
  SW.dlg.replaceChildren(
    el('header', { class: 'row swhead' }, el('h2', {}, SW.takeover ? 'Take over share' : SW.index != null ? 'Edit share' : 'New share'),
      s.host ? Object.assign(text('span', s.path ? `${s.host}:${s.path}` : s.host, 'fsk mono'), { title: s.path ? `${s.host}:${s.path}` : s.host }) : null, nav, el('span', { class: 'grow' }),
      button('Close', closeShareWizard, 'btn ghost sm')),
    SW.takeover ? el('p', { class: 'swnote small' }, `${s.host} serves this share from its own ${/^(SMB|CIFS)/i.test(SW.share.protocol || '') ? 'smb.conf' : '/etc/exports'}. `
      + 'Saving puts it in the design; deploying then comments out its lines there (after a backup) and serves it from the controller\'s own file, so it is never shared twice.'
      + (SW.share.unmanaged && SW.share.unmanaged.length ? ` These settings of it are not carried over, so add them back by hand after: ${SW.share.unmanaged.join(', ')}.` : ''),
      ' ', swRemoveOldButton()) : null,
    el('div', { class: 'swbody' }, el('section', { id: 'swmain', class: 'stack' }), el('aside', { id: 'swchecks', class: 'stack' })),
    !SW.step && !s.path ? null : el('footer', { class: 'row swfoot' },
      SW.step ? button('← Back', () => { SW.step--; swRender(); }, 'btn ghost') : null, el('span', { class: 'grow' }),
      SW.step < 3 && s.path ? el('button', { type: 'button', class: 'btn pri', onclick: () => { SW.step++; swRender(); } }, `Next: ${SW_STEPS[SW.step + 1]} →`) : null));
  swRenderStep(true);
  swRenderChecks();
}

function swRenderStep(full) {
  const main = $('#swmain');
  if (!main) return;
  const s = SW.s;
  if (SW.step === 0) {
    if (!full) return;
    const hostSel = el('select', { 'aria-label': 'Server', onchange: () => { s.host = hostSel.value; s.path = ''; swChanged(); swRender(); } },
      ...SW.hosts.map((h) => new Option(h.hostname, h.hostname)));
    hostSel.value = s.host;
    const chosen = el('div', { class: 'row swchosen' });
    const showChosen = () => chosen.replaceChildren(...[text('span', 'Share:', 'muted'),
      s.path ? text('b', s.path, 'mono') : text('span', 'browse to a folder, then "Share this folder"', 'muted')].filter(Boolean));
    const br = fsBrowser({ host: s.host, path: s.path || '/', pick: 'folder', pickLabel: 'Share this folder',
      onChange: (_p, d) => { SW.here = d; },
      onPick: swPick });
    showChosen();
    main.replaceChildren(el('div', { class: 'row' }, field('Server', hostSel), chosen),
      text('p', 'Browse the server\'s folders as the last scan saw them. Badges show disks (◉), network mounts (⇄), shares and planned mounts.', 'muted small'), br);
    return;
  }
  if (SW.step === 1) {
    if (!full) return;
    const drv = swDriver(s.proto);
    const proto = el('div', { class: 'seg wrap', role: 'group', 'aria-label': 'Protocol' }, ...['NFS', 'SMB', ...(SW.protocols || []).map((d) => d.key)].map((p) =>
      el('button', { type: 'button', 'aria-pressed': String(s.proto === p), title: (swDriver(p) || {}).help || '',
        onclick: () => { if (s.proto !== p) s.settings = {}; s.proto = p; s.version = p === 'SMB' ? 'SMB3' : 'NFSv4.2'; swChanged(); swRender(); } }, (swDriver(p) || {}).label || p)));
    const help = drv ? drv.help : s.proto === 'NFS' ? 'For Linux and macOS clients. Access is by client address; files keep their numeric owners.'
      : 'For Windows, macOS and Linux. Access is by Samba user; clients mount with a password file.';
    const name = entry(s.name, (v) => { s.name = v; swChanged(); }, { placeholder: s.path.split('/').pop() || 'share', class: 'mono' });
    const kids = [el('div', { class: 'row' }, proto, text('span', help, 'muted small')),
      field(s.proto === 'SMB' ? 'Share name (clients see //server/name)' : 'Name (for you)', name)];
    if (drv) {
      kids.push(field(drv.clients_label, entry(s.users, (v) => { s.users = v; swChanged(); }, { placeholder: '', class: 'mono' })));
      if (drv.clients_help) kids.push(text('span', drv.clients_help, 'muted small'));
      for (const f of drv.fields) kids.push(swField(f, s.settings, () => swChanged()));
    } else if (s.proto === 'NFS') {
      const ver = choice(['NFSv4.2', 'NFSv3'], s.version, (v) => { s.version = v; swChanged(); });
      kids.push(field('Version', ver), swRulesEditor());
    } else {
      kids.push(field('Who may connect (Samba users or @groups; empty = any Samba account)',
        entry(s.users, (v) => { s.users = v; swChanged(); }, { placeholder: 'gabe @family', class: 'mono' })),
      check('Read-only', s.readonly, (v) => { s.readonly = v; swChanged(); }));
      const smbFields = (SW.smb && SW.smb.fields) || [];
      if (smbFields.length) {
        const smbProxy = new Proxy({}, {
          get: (_t, prop) => (s.smb ? s.smb[prop] : undefined),
          set: (_t, prop, val) => { if (!s.smb) s.smb = {}; s.smb[prop] = val; return true; },
        });
        const adv = el('details', { class: 'swadv', ...(s.smb && Object.keys(s.smb).length ? { open: true } : {}) },
          el('summary', {}, 'SMB options'),
          el('div', { class: 'stack' }, ...smbFields.map((f) => swField(f, smbProxy, () => swChanged(), s.host))));
        kids.push(adv);
      }
    }
    main.replaceChildren(...kids);
    return;
  }
  if (SW.step === 2) {
    if (full || !main.querySelector('.swclients')) main.replaceChildren(swClientsEditor());
    else swClientResults();
    return;
  }
  // review
  const ex = swExport();
  const crit = SW.check && !SW.checking ? SW.check.crit : 0;
  const docDirty = typeof T !== 'undefined' && T.docs.get(s.host) && T.docs.get(s.host).dirty;
  const sig = JSON.stringify([ex, crit, docDirty, SW.anyway, SW.saved, SW.busy, SW.index]);
  if (!full && main._sig === sig) return;         // the same page: a button rebuilt under the pointer loses its click
  main._sig = sig;
  const anyway = check('Save even with problems (the deploy check still blocks them)', SW.anyway, (v) => { SW.anyway = v; swRenderStep(true); });
  const what = [
    `${s.host} shares ${ex.path} over ${(swDriver(ex.protocol) || {}).label || ex.protocol}${ex.protocol.startsWith('SMB') ? ` as //${s.host}/${ex.name}` : ''}`,
    swDriver(ex.protocol) ? (s.users ? `for ${s.users}` : 'for nobody yet') : ex.protocol.startsWith('NFS') ? (ex.rules.length ? `to ${ex.rules.map((r) => `${r.clients} (${r.options || 'rw'})`).join(', ')}` : 'to nobody yet: add a client rule')
      : (s.users ? `for ${s.users}${s.readonly ? ', read-only' : ''}` : `for any Samba account${s.readonly ? ', read-only' : ''}`),
    ...ex.mounts.map((m) => {
      const bits = [];
      if (!swDriver(ex.protocol)) {
        bits.push(m.automount === false ? 'no automount' : 'automount', 'nofail');
      }
      if (m.idle_min) bits.push(`idle ${m.idle_min}m`);
      if (m.options) bits.push(m.options);
      if (ex.protocol === 'SFTP') bits.push('key exchange follows policy');
      return `${m.host} mounts it at ${m.path}${bits.length ? ` (${swDriver(ex.protocol) ? '' : 'fstab: '}${bits.join(', ')})` : ''}`;
    })];
  main.replaceChildren(
    el('ul', { class: 'swsummary' }, ...what.map((t) => text('li', t))),
    SW.saved ? el('div', { class: 'card' }, text('b', `Saved in ${SW.saved.host}'s design.`, 'st-ok'),
      text('p', 'Deploying installs the server side on the server and mounts it on each client. It starts with a read-only report.', 'muted small'),
      el('div', { class: 'row start' }, button('Deploy (report first)…', () => swDeploy(SW.saved.host), 'btn pri sm'),
        button('Download the script', () => swDownload(SW.saved.host), 'btn sm'), button('Close', closeShareWizard, 'btn ghost sm')))
      : el('div', { class: 'stack' },
        docDirty ? text('p', `The topology has unsaved edits on ${s.host}: save or discard them first.`, 'st-failed') : null,
        crit ? anyway : null,
        el('div', { class: 'row' }, el('button', { type: 'button', class: 'btn pri', disabled: !!docDirty || (crit && !SW.anyway) || !s.path || !!SW.busy, onclick: () => swSave(true) },
          'Save and deploy (report first)…'),
        el('button', { type: 'button', class: 'btn', disabled: !!docDirty || (crit && !SW.anyway) || !s.path || !!SW.busy, onclick: () => swSave() },
          SW.index != null ? 'Save changes only' : 'Save only'),
        SW.index != null ? button('Remove share', swRemove, 'btn ghost danger') : null)));
}

function swRulesEditor() {
  const s = SW.s;
  const box = el('div', { class: 'mounton' });
  const below = (SW.here && SW.here.here && SW.here.here.mounts_below || []).filter((m) => m.kind === 'local');
  const draw = () => {
    const rows = s.rules.map((r, j) => {
      const who = entry(r.clients, (v) => { r.clients = v; swChanged(); }, { placeholder: '10.42.0.0/24, a host, or @netgroup', class: 'mono' });
      const preset = el('select', { 'aria-label': 'Access', onchange: () => { if (preset.value) { r.options = NFS_PRESETS[preset.value]; opts.value = r.options; swChanged(); } } },
        ...Object.keys(NFS_PRESETS).map((k) => new Option(k, k)), new Option('custom', ''));
      preset.value = Object.keys(NFS_PRESETS).find((k) => NFS_PRESETS[k] === r.options) || '';
      const opts = entry(r.options, (v) => { r.options = v; preset.value = Object.keys(NFS_PRESETS).find((k) => NFS_PRESETS[k] === v) || ''; swChanged(); }, { placeholder: 'rw,sync,no_subtree_check', class: 'mono' });
      return el('div', { class: 'stack nfsrule' }, el('div', { class: 'row' }, who, preset, button('×', () => { s.rules.splice(j, 1); swChanged(); draw(); }, 'btn ghost sm')), opts);
    });
    const subnets = new Map();             // /24s the scanned hosts live in
    for (const h of SW.hosts) {
      const m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(h.ip || '');
      if (m && h.hostname !== s.host) subnets.set(`${m[1]}.0/24`, (subnets.get(`${m[1]}.0/24`) || 0) + 1);
    }
    const have = new Set(s.rules.flatMap((r) => r.clients.split(/\s+/)));
    const add = (c) => { s.rules.push({ clients: c, options: NFS_PRESETS['read-write'] }); swChanged(); draw(); };
    const chips = [...[...subnets].map(([c, n]) => [c, `${c} (${n} host${n === 1 ? '' : 's'})`]),
      ...SW.hosts.filter((h) => h.hostname !== s.host).map((h) => [h.ip || h.hostname, h.hostname])].filter(([c]) => !have.has(c));
    const cross = below.length ? check(`Show the ${below.length} filesystem${below.length === 1 ? '' : 's'} mounted inside (crossmnt): ${below.map((m) => m.target).join(', ')}`,
      s.rules.length && s.rules.every((r) => /\bcrossmnt\b/.test(r.options)), (v) => {
        for (const r of s.rules) r.options = v ? (r.options || NFS_PRESETS['read-write']).replace(/(,crossmnt)?$/, ',crossmnt') : r.options.replace(/,?crossmnt/g, '');
        swChanged(); draw();
      }) : null;
    box.replaceChildren(text('span', 'Who may mount it: one rule per client or subnet', 'muted'), ...rows,
      el('div', { class: 'row wrap' }, button('+ Rule', () => add(''), 'btn ghost sm'),
        chips.length ? text('span', 'Add:', 'muted small') : null, ...chips.slice(0, 10).map(([c, l]) => button(l, () => add(c), 'chip'))), ...(cross ? [cross] : []));
  };
  draw();
  return box;
}

function swClientsEditor() {
  const s = SW.s;
  const box = el('div', { class: 'stack swclients' });
  const draw = () => {
    const def = '/mnt/' + ((s.name || s.path.split('/').pop() || 'share').replace(/[^A-Za-z0-9_.-]/g, '-'));
    const rows = s.mounts.map((m, j) => {
      const host = el('select', { 'aria-label': 'Client', onchange: () => { m.host = host.value; swChanged(); } }, new Option('client host…', ''),
        ...SW.hosts.filter((h) => h.hostname !== s.host).map((h) => new Option(h.hostname, h.hostname)));
      host.value = m.host || '';
      const path = entry(m.path, (v) => { m.path = v; swChanged(); }, { placeholder: def, class: 'mono' });
      const browse = button('Browse…', async () => {
        const p = await pickPath(m.host, m.path ? dirOf(m.path) : '/mnt', { pick: 'mount', title: `Mount point on ${m.host}` });
        if (p) { m.path = p; path.value = p; swChanged(); }
      }, 'btn ghost sm');
      const drv = swDriver(s.proto);
      const mFields = drv ? drv.mount_fields : s.proto === 'SMB' ? ((SW.smb && SW.smb.mount_fields) || []) : [];
      if (mFields.length && !m.settings) m.settings = {};
      const hasAdv = !!(m.options || m.idle_min || m.automount === false);
      const adv = el('details', { class: 'swadv', ...(hasAdv ? { open: true } : {}) },
        el('summary', {}, 'Advanced'),
        el('div', { class: 'stack' },
          field('Mount options (optional)', entry(m.options || '', (v) => { m.options = v; swChanged(); }, { placeholder: s.proto === 'SFTP' ? 'reconnect,cache=yes' : 'ro,soft', class: 'mono' })),
          field('Idle unmount minutes (optional)', entry(m.idle_min != null ? String(m.idle_min) : '', (v) => { m.idle_min = v === '' ? '' : Number(v); swChanged(); }, { placeholder: '10', class: 'mono' })),
          check('Automount (x-systemd.automount)', m.automount !== false, (v) => { m.automount = v ? undefined : false; swChanged(); }),
          s.proto === 'SFTP' ? text('span', 'SSH key exchange and host-key options follow the policy and cannot be overridden here.', 'muted small') : null));
      return el('div', { class: 'card swclient', dataset: { host: m.host || '', path: m.path || '' } },
        el('div', { class: 'row' }, host, path, browse, button('×', () => { s.mounts.splice(j, 1); swChanged(); draw(); }, 'btn ghost sm')),
        ...mFields.map((f) => swField(f, m.settings, () => swChanged(), m.host)),
        adv,
        el('ul', { class: 'mvcheck' }));
    });
    const unused = SW.hosts.filter((h) => h.hostname !== s.host && !s.mounts.some((m) => m.host === h.hostname));
    box.replaceChildren(
      text('p', swDriver(s.proto) ? 'Each client gets a unit of its own that mounts the share after the network is up, and the folder is created. Leave this empty to only share it.'
        : 'Each client gets an fstab line (automount, nofail, so a missing server never blocks its boot) and the folder is created. Leave this empty to only share it.', 'muted small'),
      ...rows,
      el('div', { class: 'row wrap' }, button('+ Client', () => { s.mounts.push({ host: '', path: def, settings: {} }); swChanged(); draw(); }, 'btn ghost sm'),
        unused.length ? text('span', 'Add:', 'muted small') : null,
        ...unused.slice(0, 10).map((h) => button(h.hostname, () => { s.mounts.push({ host: h.hostname, path: def, settings: {} }); swChanged(); draw(); }, 'chip'))));
    swClientResults();
  };
  draw();
  return box;
}
function swClientResults() {
  for (const card of document.querySelectorAll('.swclient')) {
    const i = [...card.parentElement.querySelectorAll('.swclient')].indexOf(card);
    const m = SW.s.mounts[i];
    const ul = card.querySelector('.mvcheck');
    if (!m || !SW.check || !m.host) { ul.replaceChildren(); continue; }
    const key = `${m.host}:${(m.path || '').replace(/\/$/, '')}`;
    const errs = SW.check.items.filter((x) => x.text.includes(key) || x.text.includes(`client ${m.host} `) || x.text.includes(`on ${m.host}`))
      .map((x) => text('li', x.text, `lv-${x.level}`));
    if (SW.check.error && /mount|SFTP|option|idle|automount/i.test(SW.check.error)) {
      errs.push(text('li', SW.check.error, 'lv-crit'));
    }
    ul.replaceChildren(...errs);
  }
}

function swRenderChecks() {
  const box = $('#swchecks');
  if (!box) return;
  const c = SW.check;
  if (!c) { box.replaceChildren(text('h3', 'Checks'), text('p', SW.checking ? 'Checking…' : 'Pick a folder to start.', 'muted small')); return; }
  const order = { crit: 0, warn: 1, ok: 2, note: 3 };
  const items = [...c.items].sort((a, b) => order[a.level] - order[b.level]);
  box.replaceChildren(...[el('div', { class: 'row' }, text('h3', 'Checks'),
    text('span', SW.checking ? 'checking…' : c.error ? 'error' : c.crit ? `${c.crit} to fix` : c.warn ? `${c.warn} warning${c.warn === 1 ? '' : 's'}` : 'all good', SW.checking ? 'muted' : c.crit || c.error ? 'st-failed' : c.warn ? 'st-running' : 'st-ok')),
  c.error ? text('p', c.error, 'st-failed') : null,
  el('ul', { class: 'mvcheck' }, ...items.map((x) => text('li', x.text, `lv-${x.level}`))),
  text('p', 'Checked against the last scan of each host. Nothing is changed until you deploy.', 'muted small')].filter(Boolean));
  if (SW.step === 3) swRenderStep(false);
}

function swDeploy(host) {
  closeSharesManager(); closeShareWizard();
  startDeploy('shares', host, 'report', `shares of ${host}`);
}
async function swSave(thenDeploy = false) {
  if (SW.busy) return;                            // two quick clicks would add the share, then refuse it as a duplicate
  const s = SW.s;
  SW.busy = true; swRenderStep(false);
  try {
    if (SW.checking) await swValidate();          // the last edit's check decides, not the one before it
    if (SW.check && SW.check.crit && !SW.anyway) return;
    const r = await (await postJSON('/api/shares', { host: s.host, export: swExport(), index: SW.index, was: swWas(SW.share), takeover: SW.takeover })).json();
    SW.saved = r; SW.index = r.index; SW.share = r.export; SW.takeover = false;     // in the design now: later saves edit it
    smReload(r.host);
    if (typeof loadGraph === 'function') loadGraph();
    if (curTab() === 'deploy' && !thenDeploy) loadDeploy();
    if (thenDeploy) swDeploy(r.host);
    else swRender();
  } catch (err) { notify(err.message, 'error'); }
  finally { SW.busy = false; if (SW.dlg) swRenderStep(false); }
}
async function swRemove() {
  const s = SW.s;
  if (!(await confirmDialog({ title: `Remove the share of ${s.path} from ${s.host}’s design?`, body: 'Hosts keep it until you deploy again.', confirm: 'Remove share', danger: true }))) return;
  try {
    await smDelete(s.host, SW.share);
    closeShareWizard();
    toast('Share removed from the design');
  } catch (err) { notify(err.message, 'error'); }
}
/* An old share, in the host's own config: instead of taking it over, take it out (oldshares.py). Not offered for a protocol the deploy
   cannot remove from a host's config, and not while the reason it cannot is known. */
function swRemoveOldButton() {
  const s = SW.s;
  const e = SW.share;
  const proto = String(e.protocol || e.proto || '');
  const b = button('Remove it from the host instead…', async () => {
    if (!SM.old.has(s.host)) await smLoadOld([s.host]);
    const now = smOld(s.host, e);
    if (now && (!now.removable || now.queued)) { notify(now.queued ? 'Already removed from the design: deploy the host’s shares.' : now.reason, 'error'); swRender(); return; }
    const doc = typeof T !== 'undefined' ? T.docs.get(s.host) : null;
    if (await smRemoveOld(s.host, [{ doc, i: SW.scanIndex, e }])) closeShareWizard();
  }, 'btn ghost sm danger');
  const info = smOld(s.host, e);
  const nfsOrSmb = /^(NFS|SMB|CIFS)/i.test(proto);
  // not offered before the controller has said whether it can go: a click would only answer with why not
  if (nfsOrSmb && !SM.old.has(s.host) && SW.oldFor !== s.host) {        // once per host: a failed load leaves the button to try on a click
    const h = s.host; SW.oldFor = h; SW.oldLoading = h;
    smLoadOld([h]).then(() => { if (SW.oldLoading === h) SW.oldLoading = null; if (SW.dlg && SW.s === s) swRender(); });
  }
  const why = !nfsOrSmb ? 'Only NFS exports and SMB shares can be removed from a host\'s own config here.'
    : SW.oldLoading === s.host && !info ? 'Checking whether it can be removed…'
    : info && !info.removable ? info.reason : info && info.queued ? 'Already removed from the design: deploy the host\'s shares.' : '';
  if (why) { b.disabled = true; b.title = why; }
  return b;
}
async function swDownload(host) {
  try {
    const res = await api(`/api/shares/script?host=${encodeURIComponent(host)}`);
    const a = document.createElement('a'); a.href = URL.createObjectURL(await res.blob());
    a.download = `shares-${host.split('.')[0].toLowerCase()}.sh`; document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  } catch (err) { notify(err.message, 'error'); }
}

/* The shares manager: every share on the hosts in view, with who may use it, who mounts it and what the checks say.
   Designed shares open in the wizard. A share only the scan knows is in the host's own config: Edit takes it over, Remove takes it
   out of that config on the next deploy (oldshares.py). */
function smDelete(host, e) {
  const q = new URLSearchParams({ host, ...swWas(e) });
  return api(`/api/shares?${q}`, { method: 'DELETE' }).then((r) => r.json()).then((r) => { smReload(host); if (typeof loadGraph === 'function') loadGraph(); return r; });
}
function smReload(host) {          // the saved design changed under the topology: fetch it again unless edits are open
  if (typeof T === 'undefined' || !T.docs.has(host) || T.docs.get(host).dirty) return;
  if (T.sel && T.sel.host === host && T.sel.key.startsWith('exp:')) T.sel = null;     // keys are list indexes
  if (T.mode === 'topo') loadDesigns();           // it refetches every doc without open edits
}
function smKey(e) {                // payloads.share_key
  const p = String(e.protocol || e.proto || '').toUpperCase();
  return /^(SMB|CIFS)/.test(p) ? `SMB|${String(e.name || '').toLowerCase()}` : p.startsWith('NFS') ? `NFS|${String(e.path || '').replace(/\/+$/, '') || '/'}` : `${p}|${e.path}|${e.name}`;
}
function openSharesManager(filter = '') {
  if (SM.dlg) return;
  SM.dlg = el('dialog', { class: 'swdlg smdlg', 'aria-label': 'Shares' });
  SM.dlg.addEventListener('cancel', (ev) => { ev.preventDefault(); closeSharesManager(); });
  SM.find = el('input', { type: 'search', placeholder: 'Filter by host, name, path or client…', 'aria-label': 'Filter shares', value: filter, oninput: smRender });
  SM.list = el('div', { class: 'smlist stack' });
  SM.dlg.append(el('header', { class: 'row swhead' }, el('h2', {}, 'Shares'), SM.find, el('span', { class: 'grow' }),
    button('+ New share', () => openShareWizard({}), 'btn pri sm'), button('Close', closeSharesManager, 'btn ghost sm')), SM.list);
  document.body.append(SM.dlg);
  SM.dlg.showModal();
  smLoad();
}
function closeSharesManager() { if (SM.dlg) { SM.dlg.close(); SM.dlg.remove(); SM.dlg = null; } }
async function smLoad() {          // the checks and what is not deployed yet; the list itself comes from the topology's docs
  if (!SM.dlg) return;
  smRender();
  const n = ++SM.req;
  const docs = [...T.docs.values()].filter((d) => d.bp && !d.dirty && d.savedAt && smDeployable(d));
  const olds = [...T.docs.values()].filter((d) => d.bp && d.source === 'scan' && (d.bp.exports || []).some((e) => !e.designed && e.fromScan)).map((d) => d.host);
  const [checks, deployed] = await Promise.all([
    Promise.all(docs.map((d) => getJSON(`/api/shares/check?host=${encodeURIComponent(d.host)}`).then((c) => [d.host, c]).catch(() => null))),
    getJSON('/api/deploy').catch(() => null), smLoadOld(olds)]);
  if (n !== SM.req || !SM.dlg) return;
  SM.checks = new Map(checks.filter(Boolean));
  SM.pending = new Set(deployed ? deployed.drift.filter((x) => x.kind === 'pending').map((x) => x.ref) : []);
  SM.access = deployed && deployed.access ? new Map(deployed.access.map((a) => [a.host, a.state])) : null;
  smRender();
}
/* The shares in a host's own config, as /api/shares/old lists them: can each be removed (and why not), the lines that would go, and
   whether a removal waits in the design for the next deploy. */
async function smLoadOld(hostsList) {
  await Promise.all(hostsList.map((h) => getJSON(`/api/shares/old?host=${encodeURIComponent(h)}`)
    .then((r) => SM.old.set(h, new Map((r.shares || []).map((x) => [smKey(x), x]))))
    .catch(() => SM.old.delete(h))));
}
// false only when the controller said so: a deploy to this host cannot start until its deploy access is set up
const smCanDeploy = (host) => !SM.access || !SM.access.has(host) || SM.access.get(host) === 'ready';
const smNoAccess = (host) => `${host} has no deploy access yet: set it up first (Deploy → Deploy access), then deploy its shares.`;
const smOld = (host, e) => (SM.old.get(host) || new Map()).get(smKey(e)) || null;
// something for the shares deploy to do: a designed share, or an old one to take out of the host's own config
const smDeployable = (doc) => designedShares(doc).length || ((doc.bp || {}).share_removals || []).length;
function smState(doc, e) {
  if (!e.designed && e.fromScan && (smOld(doc.host, e) || {}).queued) return ['removing', 'local-only', 'Removed from the design: deploying the host\'s shares takes it out of the host\'s own config, after a backup.'];
  if (!e.designed && e.fromScan) return ['on the host only', 'unknown', 'Found by the scan in the host\'s own config. This server did not deploy it and does not change it.'];
  if (e.takeover && (SM.pending.has(doc.host) || !doc.sharesDeployed)) return ['taking over', 'local-only', 'In the design: deploy to move it out of the host\'s own config into the controller\'s own file.'];
  if (e.fromScan) return ['deployed', 'protected', 'In the design and found on the host by the last scan.'];
  if (doc.sharesDeployed) return ['deployed', 'protected', 'Deployed from this design. The next scan of the host confirms it.'];
  return ['planned', 'local-only', 'In the design, not found on the host yet: deploy it, or scan again if it is already there.'];
}
function smMountedBy(doc, i, e) {
  const seen = [...(e.mounts || []).filter((m) => m.host).map((m) => `${m.host}:${m.path}`),
    ...[...T.docs.values()].flatMap((d) => (d.bp && d.bp.remotes || [])
      .filter((r) => { const f = shareSource(d, r); return f && f.host === doc.host && f.key === `exp:${i}`; }).map((r) => `${d.host}:${r.mount}`))];
  return [...new Set(seen)];
}
function smAccess(e) {
  if (e.rules && e.rules.length) return e.rules.map((r) => `${r.clients} (${r.options || 'default options'})`).join(', ');
  return [e.clients, e.options].filter(Boolean).join(' · ') || (/^(SMB|CIFS)/i.test(e.protocol || e.proto || '') ? 'any Samba account' : 'no clients');
}
function smShow(host, key) { closeSharesManager(); showTab('details'); selectBox(host, key); reveal(host, key); }
async function smEdit(doc, i, e, takeover = false) {
  if (!SW.protocols) {
    try {
      const pd = await getJSON('/api/shares/protocols');
      SW.protocols = pd.protocols || [];
      SW.smb = pd.smb || { fields: [], mount_fields: [] };
    } catch { SW.protocols = []; SW.smb = { fields: [], mount_fields: [] }; }
  }
  const managed = /^(NFS|SMB|CIFS)/i.test(e.protocol || e.proto || '') || !!swDriver(e.protocol || e.proto);
  if (managed && await openShareWizard({ host: doc.host, index: i, share: e, takeover })) return;
  smShow(doc.host, `exp:${i}`);                   // a planned host, or SFTP/S3: the topology's own form
}
async function smRemove(doc, i, e) {
  const [state] = smState(doc, e);
  const label = `${e.protocol || e.proto} ${e.name || e.path}`;
  const onHost = doc.source === 'scan' && (state === 'deployed' || state === 'taking over' || e.fromScan);
  if (!(await confirmDialog({ title: `Remove ${label} from ${doc.host}?`, confirm: 'Remove share', danger: true,
    body: onHost ? `It stays on the host and its clients until ${doc.host}’s shares are deployed: that deploy takes it off the host, after a backup.${smCanDeploy(doc.host) ? '' : ' ' + smNoAccess(doc.host)}` : '' }))) return;
  SM.error = '';
  if (doc.source !== 'scan') {                    // a planned host's design: an unsaved edit like any other
    doc.bp.exports.splice(i, 1);
    if (T.sel && T.sel.host === doc.host && T.sel.key.startsWith('exp:')) T.sel = null;
    touched(doc, 'exports');
    smRender();
    return;
  }
  let r;
  try { r = await smDelete(doc.host, e); } catch (err) { SM.error = err.message; smRender(); return; }
  if (r && r.note) notify(`Removed from the design, but ${r.note}`, 'error');
  else if (r && r.queued && r.queued.length) toast(`Removed: deploy ${doc.host}’s shares to take it off the host`);
  else toast('Removed from the design');
  if (SM.dlg) smLoad();
}
const smLabel = (e) => `${e.protocol || e.proto} ${/^(SMB|CIFS)/i.test(e.protocol || e.proto || '') ? e.name : e.path}`;
/* Remove old shares from the host's own config: confirm, naming who mounts each, then queue it in the design. picks: [{doc, i, e}],
   all on one host. Resolves true once queued. */
async function smRemoveOld(host, picks) {
  const one = picks.length === 1 ? picks[0] : null;
  const body = picks.map(({ doc, i, e }) => {
    const info = smOld(host, e) || {};
    const by = doc && i != null ? smMountedBy(doc, i, e) : [];
    const where = info.own_file ? `${info.own_file}, the controller’s own file from an earlier setup: the deploy writes it again without it`
      : (info.edits || []).map((x) => `${x.file}: ${x.old.join(' ⏎ ')}`).join('; ');
    return `${smLabel(e)}${where ? `, from ${where}` : ''}. ${by.length ? `Mounted on ${by.join(', ')}: those mounts stop working.` : 'No client the controller knows of mounts it.'}`;
  });
  body.push(`It takes effect when ${host}’s shares are deployed: each file is backed up first${picks.every(({ e }) => (smOld(host, e) || {}).own_file) ? '' : ', and the deploy refuses a file of the host’s own that changed since the last scan'}.`);
  const proto = one ? String(one.e.protocol || one.e.proto || '') : '';
  const clients = one && /^NFS/i.test(proto) ? [...new Set(String((smOld(host, one.e) || one.e).clients || '').split(/\s+/).filter(Boolean))] : [];
  const fields = clients.length > 1 ? clients.map((c, j) => ({ name: `c${j}`, label: `Remove for ${c}`, type: 'checkbox', value: true })) : [];
  if (smCanDeploy(host)) fields.push({ name: 'deploy', label: `Deploy ${host}’s shares now (a read-only report first)`, type: 'checkbox', value: false });
  else body.push(smNoAccess(host));
  const v = await formDialog({ title: one ? `Remove ${smLabel(one.e)} from ${host}?` : `Remove ${picks.length} old shares from ${host}?`,
    body: body.join('\n\n'), fields, confirm: one ? 'Remove share' : 'Remove shares' });
  if (!v) return false;
  const only = clients.length > 1 ? clients.filter((_c, j) => v[`c${j}`]) : clients;
  if (clients.length > 1 && !only.length) { notify('Tick at least one client to remove it for.', 'error'); return false; }
  const some = clients.length > 1 && only.length < clients.length;
  try {
    await postJSON('/api/shares/old', { host, shares: picks.map(({ e }) => ({ protocol: e.protocol || e.proto, name: e.name, path: e.path, ...(some ? { clients: only } : {}) })) });
  } catch (err) { notify(err.message, 'error'); return false; }
  SM.sel.delete(host);
  smReload(host);
  if (typeof loadGraph === 'function') loadGraph();
  if (v.deploy) { swDeploy(host); return true; }
  toast(picks.length === 1 ? 'Share removed from the design: deploy the host’s shares to take it off the host' : `${picks.length} shares removed from the design: deploy the host’s shares to take them off the host`);
  if (SM.dlg) smLoad();
  return true;
}
async function smKeepOld(host, e) {
  try {
    await api(`/api/shares/old?${new URLSearchParams({ host, protocol: e.protocol || e.proto, name: e.name || '', path: e.path || '' })}`, { method: 'DELETE' });
  } catch (err) { SM.error = err.message; smRender(); return; }
  smReload(host);
  if (typeof loadGraph === 'function') loadGraph();
  smLoad();
}
function smRow(doc, i, e, chk) {
  const [state, cls, why] = smState(doc, e);
  const scanOnly = !e.designed && e.fromScan;
  const old = scanOnly ? smOld(doc.host, e) : null;
  const sel = SM.sel.get(doc.host) || new Set();
  const dirty = doc.dirty ? `Save or discard the edits on ${doc.host} first` : '';
  const items = chk ? chk.items.filter((x) => ['crit', 'warn'].includes(x.level) && chk.exports[x.export] && smKey(chk.exports[x.export]) === smKey(e)) : [];
  const by = smMountedBy(doc, i, e);
  const act = (label, fn, cls2) => { const b = button(label, fn, cls2); if (dirty) { b.disabled = true; b.title = dirty; } return b; };
  const pill = text('span', state, `pill ${cls}`); pill.title = why;
  return el('li', { class: 'card smrow' },
    el('div', { class: 'row' }, text('span', e.protocol || e.proto || '?', 'fsk'), text('b', e.name || e.path, 'mono'), pill, el('span', { class: 'grow' }),
      button('Show', () => smShow(doc.host, `exp:${i}`), 'btn ghost sm'),
      act(scanOnly ? 'Edit (take over)' : 'Edit', () => smEdit(doc, i, e, scanOnly), 'btn sm'),
      !scanOnly ? act('Remove', () => smRemove(doc, i, e), 'btn ghost sm danger')
        : old && old.queued ? act('Keep it', () => smKeepOld(doc.host, e), 'btn ghost sm')
          : smRemoveOldAct(doc, i, e, old, act)),
    el('dl', { class: 'smfacts' }, text('dt', 'Folder'), text('dd', e.path || '?', 'mono'), text('dt', 'Access'), text('dd', smAccess(e), 'mono'),
      text('dt', 'Mounted on'), text('dd', by.length ? by.join(', ') : 'no client', by.length ? 'mono' : 'muted')),
    scanOnly && old && old.queued ? text('p', old.own_file ? `Removed from the design. Deploying ${doc.host}’s shares writes ${old.own_file} again without it, after a backup.`
      : `Removed from the design. Deploying ${doc.host}’s shares takes it out of ${old.edits.map((x) => x.file).filter((f, j, a) => a.indexOf(f) === j).join(', ') || 'the host’s own config'}, after a backup.`, 'muted small')
      : scanOnly ? el('div', { class: 'row' }, old && old.removable ? check('Select', sel.has(smKey(e)), (v) => { if (v) sel.add(smKey(e)); else sel.delete(smKey(e)); SM.sel.set(doc.host, sel); smRender(); }) : null,
        text('p', 'In the host\'s own config. Edit takes it over: deploying moves it into the controller\'s own file. Remove takes it out of the host\'s config on the next deploy.', 'muted small')) : null,
    items.length ? el('ul', { class: 'mvcheck' }, ...items.map((x) => text('li', x.text, `lv-${x.level}`))) : null);
}
function smRemoveOldAct(doc, i, e, old, act) {
  const b = act('Remove…', () => smRemoveOld(doc.host, [{ doc, i, e }]), 'btn ghost sm danger');
  const why = !/^(NFS|SMB|CIFS)/i.test(String(e.protocol || e.proto || '')) ? 'Only NFS exports and SMB shares can be removed from a host\'s own config here.'
    : !SM.old.has(doc.host) ? 'Checking whether it can be removed…' : old && !old.removable ? old.reason : '';
  if (why && !b.disabled) { b.disabled = true; b.title = why; }
  return b;
}
function smRender() {
  if (!SM.dlg) return;
  const q = SM.find.value.trim().toLowerCase();
  const groups = [];
  for (const host of T.order) {
    const doc = T.docs.get(host);
    if (!doc || !doc.bp) continue;
    const rows = (doc.bp.exports || []).map((e, i) => [i, e]).filter(([i, e]) => !q
      || [host, e.protocol, e.proto, e.name, e.path, smAccess(e), ...smMountedBy(doc, i, e)].join(' ').toLowerCase().includes(q));
    if (!rows.length) continue;
    const chk = SM.checks.get(host);
    const designed = smDeployable(doc);
    const picked = [...(SM.sel.get(host) || [])].map((k) => (doc.bp.exports || []).findIndex((e) => !e.designed && e.fromScan && smKey(e) === k))
      .filter((i) => i >= 0 && (smOld(host, doc.bp.exports[i]) || {}).removable).map((i) => ({ doc, i, e: doc.bp.exports[i] }));
    const blocked = (b) => { if (doc.dirty) { b.disabled = true; b.title = `Save or discard the edits on ${host} first`; } return b; };
    const noAccess = (b) => { if (!b.disabled && !smCanDeploy(host)) { b.disabled = true; b.title = smNoAccess(host); } return b; };
    groups.push(el('section', { class: 'stack' },
      el('div', { class: 'row wrap' }, text('h3', host, 'mono'),
        doc.dirty ? text('span', 'unsaved edits', 'dirty') : null,
        SM.pending.has(host) ? text('span', 'design changed, not deployed', 'pill local-only') : null,
        doc.source === 'scan' && !smCanDeploy(host) ? Object.assign(text('span', 'no deploy access', 'pill unknown'), { title: smNoAccess(host) }) : null,
        chk && chk.crit ? text('span', `${chk.crit} to fix`, 'st-failed') : null,
        el('span', { class: 'grow' }),
        picked.length ? blocked(button(`Remove selected (${picked.length})…`, () => smRemoveOld(host, picked), 'btn ghost sm danger')) : null,
        blocked(button('+ Share here', () => openShareWizard({ host }).then((ok) => { if (!ok) { closeSharesManager(); addExport(doc); } }), 'btn ghost sm')),
        designed ? blocked(button('Checks & script', () => { closeSharesManager(); deployShares(doc); }, 'btn ghost sm')) : null,
        designed && doc.source === 'scan' ? blocked(button('Fix perms…', () => { closeSharesManager(); startDeploy('shares', host, 'report', `fix share permissions for ${host}`, { fix_perms: true }); }, 'btn ghost sm')) : null,
        doc.source === 'scan' && !smCanDeploy(host) && typeof setupForm === 'function' && (can('access.manage') || can('deploy.setup'))
          ? button('Set up deploy access…', () => { closeSharesManager(); setupForm(host); }, 'btn sm') : null,
        designed && doc.source === 'scan' ? noAccess(blocked(button('Deploy (report first)…', () => { closeSharesManager(); startDeploy('shares', host, 'report', `shares of ${host}`); }, 'btn sm'))) : null),
      el('ul', { class: 'smshares' }, ...rows.map(([i, e]) => smRow(doc, i, e, chk)))));
  }
  const any = T.order.some((h) => ((T.docs.get(h) || {}).bp || {}).exports && T.docs.get(h).bp.exports.length);
  SM.list.replaceChildren(...[SM.error ? text('p', SM.error, 'st-failed') : null, ...groups,
    groups.length ? null : text('p', any ? 'No share matches the filter.' : 'No shares on the hosts in view yet. Add one with + New share.', 'muted')].filter(Boolean));
}
