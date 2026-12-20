'use strict';
/* Admin → Host Users (hostusers.py): one list of Linux accounts, with their Samba passwords, kept the same on every host set up for deploys.
   Add, change and remove an account; give one account, or every account at once, a new password, which comes back once as a CSV
   download and is kept nowhere: not here once the box is hidden, and not on the server. Each change is a signed deploy, followed here. */

const HU = { data: null, find: '', csv: null, poll: 0, gid: null };

const huMsg = (msg, ok) => { const m = $('#humsg'); m.hidden = !msg; m.className = ok ? 'st-ok' : 'st-failed'; m.replaceChildren(msg || ''); };
const huDo = async (fn) => { try { await fn(); } catch (err) { huMsg(err.message, false); } };
const huSend = (path, method, body) => api(path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) }).then((r) => r.json());

function huSave(csv, filename) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  a.download = filename;
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

function huForgetCsv() {
  HU.csv = null;
  const box = $('#hucsv');
  if (box) { box.replaceChildren(); box.hidden = true; }
}

/* The passwords are in this answer only: saved at once, and kept in this page only until the box is hidden or the section left. */
function huShowCsv(got) {
  if (!got.csv) return;
  HU.csv = { csv: got.csv, filename: got.filename };
  huSave(got.csv, got.filename);
  const n = got.csv.trim().split('\n').length - 1;
  const box = $('#hucsv');
  box.hidden = false;
  box.replaceChildren(
    text('p', `${n} new password${n === 1 ? '' : 's'} saved as ${got.filename}. They are shown this once: no copy is kept. Keep the file somewhere safe, and delete it once the passwords are handed out.`),
    el('div', { class: 'row wrap' },
      button('Download again', () => huSave(HU.csv.csv, HU.csv.filename), 'btn sm'),
      button('Hide (forget them here)', huForgetCsv, 'btn ghost sm')));
}

/* ── the deploy each change starts ─────────────────────────────────── */
function huFollow(gid, note) {
  clearTimeout(HU.poll);
  HU.gid = gid;
  const box = $('#hurun');
  if (!gid) { box.hidden = !note; box.replaceChildren(note ? text('p', note, 'muted small') : ''); return; }
  box.hidden = false;
  const tick = async () => {
    if (HU.gid !== gid || AD.sec !== 'hostusers') return;
    let data;
    try { data = await getJSON(`/api/deploy/groups/${gid}`); } catch (err) { box.replaceChildren(text('p', err.message, 'st-failed')); return; }
    const g = data.group || {}, runs = data.runs || [];
    const running = g.state === 'running' || runs.some((r) => ['queued', 'running'].includes(r.status));
    box.replaceChildren(
      el('div', { class: 'row wrap' }, text('strong', g.title || 'host users'), text('span', ` · ${running ? 'running…' : g.state}`, running ? 'muted' : g.state === 'ok' ? 'st-ok' : 'st-failed'),
        button('Close', () => { HU.gid = null; box.hidden = true; }, 'btn ghost sm')),
      el('ol', { class: 'list' }, ...runs.map((r) => el('li', {},
        el('div', { class: 'row wrap' }, text('span', r.host, 'bold'), text('span', r.status, r.status === 'ok' ? 'st-ok' : ['queued', 'running'].includes(r.status) ? 'muted' : 'st-failed')),
        r.output ? el('details', {}, el('summary', {}, 'Output'), text('pre', r.output, 'pub')) : ''))));
    if (running) HU.poll = setTimeout(tick, 2000);
    else loadHostUsers(false);
  };
  tick();
}

function huAfter(got, done) {
  huShowCsv(got);
  huFollow(got.group, got.note);
  huMsg(done, true);
  HU.data = { ...HU.data, users: got.users };
  huRender();
}

/* ── the list ──────────────────────────────────────────────────────── */
function huWhere(u) { return u.hosts.length ? u.hosts.join(', ') : `all hosts (${HU.data.hosts.length})`; }

function huFields(u = {}) {
  const d = HU.data;
  return [
    ...(u.username ? [] : [{ name: 'username', label: 'Username', required: true, placeholder: 'alice', maxlength: 32,
      validate: (v) => (/^[a-z_][a-z0-9_-]{0,31}$/.test(v) ? '' : 'lower case letters, digits, _ and -, starting with a letter') }]),
    { name: 'full_name', label: 'Full name', value: u.full_name || '', maxlength: 64 },
    { name: 'uid', label: 'UID (the same on every host; blank picks the next free one from 3000)', value: u.uid ?? '', inputmode: 'numeric',
      validate: (v) => (!v || (/^\d+$/.test(v) && +v >= 1000 && +v <= 59999) ? '' : 'a number from 1000 to 59999') },
    { name: 'groups', label: 'Groups (space or comma separated)', value: u.username ? u.groups.join(' ') : 'sfshare',
      hint: `sfshare is the shared folders' group (GID 2900). A privileged group (${d.privileged_groups.slice(0, 6).join(', ')}…) also takes the hosts.command permission.` },
    { name: 'hosts', label: 'Hosts (blank: every host set up for deploys)', value: (u.hosts || []).join(' '),
      hint: d.hosts.length ? `Set up for deploys: ${d.hosts.join(', ')}` : 'No host is set up for deploys yet.' },
    { name: 'shell', label: 'Shell', value: u.shell || '/bin/bash', validate: (v) => (d.shells.includes(v) ? '' : `one of ${d.shells.join(', ')}`) },
    { name: 'samba', label: 'Samba account too (same password, for SMB shares)', type: 'checkbox', value: !!u.samba },
    ...(u.username ? [{ name: 'locked', label: 'Locked: no sign-in, by password or SSH key', type: 'checkbox', value: !!u.locked }] : []),
  ];
}

const huBody = (f) => ({ ...f, uid: f.uid === '' ? null : f.uid, groups: f.groups.split(/[\s,]+/).filter(Boolean), hosts: f.hosts.split(/[\s,]+/).filter(Boolean) });

async function huAdd() {
  const f = await formDialog({ title: 'Add a host account', confirm: 'Add and apply',
    body: 'The account is made on each host it names, as a signed deploy. A password is made for it and downloaded once as a CSV.', fields: huFields() });
  if (f === null) return;
  const got = await huSend('/api/hostusers', 'POST', huBody(f));
  huAfter(got, `${f.username} added.`);
}

async function huEdit(u) {
  const f = await formDialog({ title: `Change ${u.username}`, confirm: 'Save and apply',
    body: 'Hosts it no longer names have it taken off, if it was made there from here. A different UID is not applied to a host where it already exists, since its files would be orphaned.', fields: huFields(u) });
  if (f === null) return;
  const got = await huSend(`/api/hostusers/${encodeURIComponent(u.username)}`, 'PUT', huBody(f));
  huAfter(got, `${u.username} changed.`);
}

async function huPassword(u) {
  const f = await formDialog({ title: `New password for ${u.username}`, confirm: 'Set password',
    body: `Set on ${huWhere(u)}${u.samba ? ', and as its Samba password' : ''}. Leave it blank for a new random one, downloaded once as a CSV.`,
    fields: [{ name: 'password', label: 'Password (blank: make one)', type: 'password', validate: (v) => (!v || v.length >= HU.data.min_password ? '' : `at least ${HU.data.min_password} characters`) }] });
  if (f === null) return;
  const got = await huSend('/api/hostusers/passwords', 'POST', { users: [u.username], ...(f.password ? { password: f.password } : {}) });
  f.password = '';
  huAfter(got, `${u.username}'s password is being set.`);
}

async function huRemove(u) {
  const f = await formDialog({ title: `Remove ${u.username}?`, confirm: 'Remove',
    body: `Taken off ${huWhere(u)}, with its Samba account, where it was made from here. An account that was on a host before (adopted or not) is left there.`,
    fields: [{ name: 'remove_home', label: 'Delete its home folder too, where it was made from here (takes deploy.destructive). A home that was there before, a mount point or one on a shared or network file system (an NFS /home) is always kept', type: 'checkbox', value: false }] });
  if (f === null) return;
  const got = await huSend(`/api/hostusers/${encodeURIComponent(u.username)}`, 'DELETE', f);
  huAfter(got, `${u.username} is being removed.`);
}

async function huAdopt(u) {
  if (!(await confirmDialog({ title: `Adopt ${u.username} where it was there before?`, confirm: 'Adopt', danger: true,
    body: `On ${huWhere(u)}, an account ${u.username} that was there before this server managed it, with UID ${u.uid}, is taken over: its password, Samba password, groups, shell, full name and lock become the list's. Without this it is left alone and reported as a conflict. An adopted account is never deleted from here. Takes hosts.command, and is audited.` }))) return;
  const got = await huSend(`/api/hostusers/${encodeURIComponent(u.username)}/adopt`, 'POST', {});
  huAfter(got, `${u.username} is being adopted.`);
}

async function huRotateAll() {
  const list = HU.data.users;
  if (!(await confirmDialog({ title: `New passwords for all ${list.length} accounts?`, confirm: 'Change every password', danger: true,
    body: 'Each account gets a new random password on every host it is on, and its Samba password too. The old passwords stop working as each host takes the new ones.\n\nThe new passwords download once, as a CSV. No copy is kept: if the file is lost, change them again.',
    items: list.map((u) => `${u.username} · ${huWhere(u)}`) }))) return;
  const got = await huSend('/api/hostusers/passwords', 'POST', {});
  huAfter(got, `New passwords for ${got.changed.length} account${got.changed.length === 1 ? '' : 's'}${got.skipped.length ? `; not on any host: ${got.skipped.join(', ')}` : ''}.`);
}

async function huSync(mode) {
  const got = await huSend('/api/hostusers/sync', 'POST', { mode });
  huAfter(got, mode === 'apply' ? 'Every host is being brought in line with the list.' : 'Dry run started: nothing changes.');
}

function huRow(u) {
  const apply = can('deploy.apply');
  const tags = [u.uid != null ? `UID ${u.uid}` : '', u.adopt ? 'adopted' : '', u.groups.length ? `groups ${u.groups.join(', ')}` : 'no extra groups', u.shell, u.samba ? 'Samba' : '', u.locked ? 'locked' : ''].filter(Boolean).join(' · ');
  return el('li', {},
    el('div', { class: 'row wrap' }, text('span', u.username, 'bold'), u.full_name ? text('span', u.full_name, 'muted') : '', u.locked ? text('span', 'locked', 'st-failed small') : ''),
    text('span', `${tags} · on ${huWhere(u)}`, 'm'),
    el('span', { class: 'm' }, 'password ', u.password_changed_at ? timeEl(u.password_changed_at) : 'never set from here'),
    apply ? el('div', { class: 'row wrap' },
      button('Edit', () => huDo(() => huEdit(u)), 'btn ghost sm'),
      button('New password', () => huDo(() => huPassword(u)), 'btn ghost sm'),
      can('hosts.command') && !u.adopt ? button('Adopt existing', () => huDo(() => huAdopt(u)), 'btn ghost sm') : '',
      button('Remove', () => huDo(() => huRemove(u)), 'btn ghost sm danger')) : '');
}

function huRender() {
  const d = HU.data;
  if (!d) return;
  const q = HU.find.trim().toLowerCase();
  const shown = d.users.filter((u) => !q || [u.username, u.full_name, ...u.groups, ...u.hosts].some((s) => String(s).toLowerCase().includes(q)));
  const apply = can('deploy.apply'), any = d.users.length > 0;
  if (!$('#hufind')) {      // made once, so typing in the filter keeps its focus
    const find = el('input', { id: 'hufind', type: 'search', placeholder: 'Filter name, group or host…', 'aria-label': 'Filter host accounts', value: HU.find });
    find.addEventListener('input', () => { HU.find = find.value; huRender(); });
    $('#hutools').replaceChildren(
      apply ? button('Add account', () => huDo(huAdd), 'btn pri') : '',
      apply ? Object.assign(button('New passwords for everyone → CSV', () => huDo(huRotateAll), 'btn'), { id: 'hurotate' }) : '',
      can('deploy.report') ? Object.assign(button('Dry run', () => huDo(() => huSync('report')), 'btn ghost'), { id: 'hudry' }) : '',
      apply ? Object.assign(button('Sync to hosts', () => huDo(() => huSync('apply')), 'btn ghost'), { id: 'husync' }) : '',
      find);
  }
  for (const id of ['#hurotate', '#hudry', '#husync']) { const b = $(id); if (b) b.hidden = !any; }
  $('#hulist').replaceChildren(...(shown.length ? shown.map(huRow)
    : [el('li', {}, text('span', d.users.length ? 'No account matches the filter.' : 'No host accounts yet. Add one, and it is made on every host set up for deploys.', 'muted'))]));
  const gone = $('#huremoved');
  gone.hidden = !d.removed.length;
  gone.replaceChildren(el('summary', {}, `Removed (${d.removed.length}): still taken off hosts at each sync`),
    el('ol', { class: 'list' }, ...d.removed.map((u) => el('li', {},
      el('div', { class: 'row wrap' }, text('span', u.username, 'bold'), text('span', ' removed ', 'm'), timeEl(u.removed_at),
        u.remove_home ? text('span', ' · with its home folder', 'm') : ''),
      button('Forget', () => huDo(async () => {
        if (!(await confirmDialog({ title: `Forget ${u.username}?`, confirm: 'Forget', body: 'Later syncs no longer take it off hosts. Do this once every host has had it removed.' }))) return;
        const got = await huSend(`/api/hostusers/${encodeURIComponent(u.username)}/forget`, 'POST', {});
        huMsg(`${u.username} forgotten.`, true);
        HU.data = { ...HU.data, users: got.users };
        loadHostUsers(false);
      }), 'btn ghost sm')))));
  $('#hunohosts').hidden = d.hosts.length > 0;
}

async function loadHostUsers(reset = true) {
  if (reset) { huMsg('', true); huForgetCsv(); }
  try {
    HU.data = await getJSON('/api/hostusers');
    huRender();
  } catch (err) { huMsg(err.message, false); }
}
