'use strict';
/* Staged change plans: folders, btrfs, mounts and drives. Tasks are staged from the topology view (actions on boxes
   and in the folder browser), reviewed and checked in the Changes tab, and downloaded as a Bash script or an Ansible
   playbook. Task forms are built from /api/changes/types. Loaded after moves.js; uses the shared helpers. */

const CH = { types: null, plans: [], plan: { name: '', tasks: [] }, dirty: false, result: null };
sfUnsaved({ id: 'changes', label: 'the change plan you were editing', kept: true, dirty: () => CH.dirty });      // chKeep() holds its draft in this browser
const CH_DRAFT = 'sf.changes.draft';
/* The draft belongs to the account that staged it (sfStash and sfRecall stamp it with the name), so another account on this browser never sees
   it, and the same account finds it again after a reload or a new session. A draft from before the stamp has no owner: it is removed, not
   handed to whoever signs in next. */
try {
  const old = JSON.parse(localStorage.getItem(CH_DRAFT) || 'null');
  if (old && !(typeof old.user === 'string' && 'value' in old)) localStorage.removeItem(CH_DRAFT);
} catch { try { localStorage.removeItem(CH_DRAFT); } catch { /* storage blocked */ } }
CH.user = null;                  // who is signed in, known when /api/me answers; nothing is recalled or kept before that
function chRestore(user) {
  CH.user = user || '';
  const d = sfRecall(CH_DRAFT, null, CH.user);
  if (!CH.dirty && !CH.plan.tasks.length && !CH.plan.name && !CH.plan.id && d && Array.isArray(d.tasks)) {
    CH.plan = d;
    CH.dirty = Boolean(d.dirty);
  } else chKeep();               // something was staged before the answer came: it is this account's, so it is kept
  renderStageBar();
  if (T.mode === 'topo') renderTopo();
  if (!$('#tab-changes').hidden) renderChanges();
}
sfMe().then((me) => chRestore(me.username), () => { /* signed out: the page is on its way to /login */ });

function chKeep() {
  if (CH.user === null) return;
  if (!CH.plan.tasks.length && !CH.plan.name && !CH.plan.id) {
    if (sfRecall(CH_DRAFT, null, CH.user)) sfStash(CH_DRAFT, null, CH.user);      // only its own: another account's draft is not this one's to remove
  } else sfStash(CH_DRAFT, { ...CH.plan, dirty: CH.dirty }, CH.user);
}
async function chTypes() { if (!CH.types) CH.types = (await getJSON('/api/changes/types')).types; return CH.types; }
function chTouch() {
  CH.dirty = true;
  CH.result = null;
  if (CH.plan.ran_at) CH.plan.ran_at = null;
  chKeep();
  renderStageBar();
  if (T.mode === 'topo') renderTopo();
}

function taskTitle(t) {
  const p = t.params || {};
  return ({
    dir: () => `Create folder ${p.path}`, rename: () => `Rename ${p.path} → ${p.dest}`, trash: () => `Move ${p.path} to the trash`,
    archive: () => `Compress ${p.path} → ${p.dest} (${p.codec || 'zstd-ultra'}${p.compress_host ? ', via ' + p.compress_host : ''}${p.trash_source ? ', trash original' : ''})`,
    'archive-extract': () => `Extract ${p.archive} → ${p.dest}`,
    symlink: () => `Link ${p.path} → ${p.target}`, perms: () => `Owner and permissions of ${p.path}`,
    subvolume: () => `Create subvolume ${p.path}`, snapshot: () => `Snapshot ${p.source} → ${p.dest}`,
    'to-subvolume': () => `Turn ${p.path} into a subvolume`, 'btrfs-add': () => `Add ${p.device} to the pool at ${p.target}`,
    'btrfs-balance': () => `Convert ${p.target} to ${p.data}/${p.metadata}`, scrub: () => `Scrub ${p.target}`,
    mount: () => `Mount ${p.source}${p.subvol ? '[' + p.subvol + ']' : ''} at ${p.target}`,
    'mount-options': () => `Mount options of ${p.target}: ${p.options}`, unmount: () => `Unmount ${p.target}`,
    partition: () => `Partition ${p.disk}${p.fstype ? ' and format it ' + p.fstype : ''}`,
    'partition-add': () => `Add partition ${p.name} (${p.size || 'the rest'}) on ${p.disk}${p.fstype ? ' and format it ' + p.fstype : ''}`,
    'partition-edit': () => `Edit partition ${p.partition} on ${p.disk}`,
    'partition-delete': () => `Delete partition ${p.partition} from ${p.disk}${p.method && p.method !== 'quick' ? ' (' + p.method + ')' : ''}`,
    'drive-wipe': () => `Securely wipe ${p.device} (${p.method})`,
    'secure-delete': () => `Securely delete ${p.path} (${p.method})`,
    format: () => `Format ${p.device} as ${p.fstype}${p.secure_wipe ? ' (' + p.secure_wipe + ')' : ''}`, label: () => `Label ${p.target} "${p.label}"`,
    'vm-create': () => `VM ${p.name} from ${p.image || 'an image'}${p.spec ? ' (' + p.spec + ')' : ''}`,
    packages: () => `Packages of ${p.from_host}${p.skip ? ', less ' + p.skip : ''}`,
    accounts: () => `Accounts of ${p.from_host}`, 'config-files': () => `Share files of ${p.from_host}`,
    services: () => `Services of ${p.from_host}`, 'md-array': () => `Create mdadm array ${p.name} (${p.level}) on ${p.devices}`,
    'vm-snapshot': () => (p.action === 'delete' ? `Delete snapshot ${p.snapshot} of ${p.name}` : `Snapshot ${p.name}${p.snapshot ? ' as ' + p.snapshot : ''}${p.disk_only === false ? ' (with memory)' : ''}`),
    'vm-revert': () => `Revert ${p.name} to ${p.snapshot}`, 'vm-edit': () => `Change VM ${p.name}`,
    'libvirt-network': () => (p.state === 'absent' ? `Remove network ${p.name}` : `Network ${p.name} (${p.mode || 'nat'}${p.address ? ' ' + p.address : ''})`),
    'libvirt-pool': () => (p.state === 'absent' ? `Remove pool ${p.name}` : `Pool ${p.name} (${p.type || 'dir'} ${p.path || p.source || ''})`),
    'vm-send': () => `Send VM ${p.name} to ${p.dest_host}:${p.dest}${p.live ? ' (live)' : ''}`, 'vm-define': () => `Define VM ${p.name} on ${p.folder}`,
    'managed-workload-remove': () => `Remove managed ${p.runtime} ${p.runtime === 'lxc' ? 'container' : 'stack'} ${p.name}`,
    'workload-action': () => `${(p.action || '').replace('-', ' ').replace(/^./, (c) => c.toUpperCase())} ${p.runtime} ${p.name}`, 'workload-remove': () => `Remove ${p.runtime} ${p.name}`,
    'mac-setup': () => `Set up ${p.framework === 'selinux' ? 'SELinux (permissive)' : p.framework === 'enforce' ? 'SELinux enforcing' : 'AppArmor'}`,
    'selinux-boolean': () => `SELinux boolean ${p.name} → ${p.value}`,
    'selinux-relabel': () => `SELinux label ${p.path} as ${p.type}`,
    'apparmor-local': () => `AppArmor local rules for ${p.profile}`,
    'apparmor-mode': () => `AppArmor ${p.profile} → ${p.mode}`,
    'vm-mac': () => `Allow VM storage access on ${p.path}`,
    'fw-rule': () => `${p.state === 'absent' ? 'Remove firewall rule' : 'Firewall ' + (p.action || 'allow')} ${p.proto || ''}${p.port ? '/' + p.port : ''}${p.source ? ' from ' + p.source : ''}`,
    'fw-fence': () => `Fence ${p.service || p.name} to ${p.clients || 'selected subnets'}`,
    'ips-decision': () => `${p.state === 'lifted' ? 'Unban' : 'Ban'} ${p.ip} in ${p.tool}`,
    'unit-state': () => `Set service ${p.unit} → ${p.state}`,
    'tool-install': () => `Install Toolbox entry ${p.tool}`,
    'tool-remove': () => `Remove Toolbox entry ${p.tool} (keep data)`,
    'tool-data-remove': () => `Remove data of Toolbox entry ${p.tool}`,
    'runtime-install': () => `Install runtime ${p.runtime}`,
    'secret-file': () => `Write secret ${p.secret} to ${p.path}`,
    stack: () => `Deploy compose stack ${p.name} at ${p.dir || p.folder || p.path || ''}`,
    lxc: () => `Configure LXC container ${p.name}`,
    incus: () => `Configure Incus instance ${p.name}`,
    'vm-iso': () => `Create VM ${p.name} from ISO`,
    netconsole: () => `${p.state === 'absent' ? 'Disable' : 'Configure'} netconsole`,
    'wg-interface': () => `${p.state === 'absent' ? 'Remove' : 'Configure'} WireGuard ${p.interface || 'sf0'}`,
    'wg-peer': () => `${p.state === 'absent' ? 'Remove' : 'Configure'} WireGuard peer on ${p.interface || 'sf0'}`,
    'wg-forward': () => `${p.state === 'absent' ? 'Disable' : 'Enable'} WireGuard hub forwarding on ${p.interface || 'sf0'}`,
    'wg-rotate': () => `Rotate WireGuard key (${p.phase || 'prepare'})`,
    'ssh-ca-trust': () => `${p.state === 'absent' ? 'Remove' : 'Configure'} SSH CA trust`,
    'ssh-ca-krl': () => `Update SSH CA revoked keys list`,
    'xo-vm': () => `Xen Orchestra VM ${p.name} from template ${(p.template || '').slice(0, 13)}`,
    'api-pve-power': () => `Proxmox VE ${p.op} guest ${p.vmid}`,
    'api-pve-snapshot': () => `Proxmox VE ${p.op} snapshot ${p.snapshot} of guest ${p.vmid}`,
    'api-pve-rollback': () => `Proxmox VE rollback guest ${p.vmid} to ${p.snapshot}`,
    'api-pve-backup': () => `Proxmox VE backup guest ${p.vmid} to ${p.storage}`,
    'api-pbs-restore-test': () => `PBS verify ${p.backup_type}/${p.backup_id} in ${p.datastore}`,
    'api-pbs-backup': () => (p.sync_job ? `PBS sync ${p.sync_job}` : `PBS pull ${p.remote}:${p.remote_store} → ${p.datastore}`),
    'api-truenas-snapshot': () => (p.op === 'replicate' ? `TrueNAS run replication task ${p.task_id}` : `TrueNAS ${p.op} snapshot ${p.dataset}@${p.snapshot}`),
    'api-xo-snapshot': () => `Xen Orchestra snapshot VM ${(p.vm || '').slice(0, 13)} as ${p.name}`,
    'api-xo-power': () => `Xen Orchestra ${p.op} VM ${(p.vm || '').slice(0, 13)}`,
    'api-stack-redeploy': () => `Redeploy ${p.resource || 'stack'} ${p.stack}`,
  }[t.type] || (() => CH.titles.get(chTitleKey(t)) || t.title || CH.types?.[t.type]?.label || t.type))();
}
/* The server titles every step type (changes.title); this page writes its own for many of them. A plan read from the server and a
   check bring the server's, kept here by type and params, so an edit (new params) never shows the title of what was there before. */
CH.titles = new Map();
const chTitleKey = (t) => `${t.type}\n${JSON.stringify(t.params || {})}`;
function chLearnTitles(tasks, titles) {
  tasks.forEach((t, i) => { if (titles[i]) CH.titles.set(chTitleKey(t), titles[i]); });
}
const tasksOn = (host) => (CH.plan.ran_at && !CH.dirty) ? [] : CH.plan.tasks.filter((t) => t.host === host);
function mountFor(host, path) {      // the mount a path is on, from the topology (the path itself when unknown)
  const m = (T.docs.get(host) || {}).m;
  return (m && containing(path, [...m.nodes.values()].filter((x) => x.kind === 'mount' && !x.planned).map((x) => x.target))) || path;
}

/* ── staging from the topology ───────────────────────────────────── */
async function openTask(type, host, preset = {}, edit = null) {
  const types = await chTypes();
  const spec = types[type];
  // a VM step's spec is picked from the saved ones: its empty fields are filled from it when the plan is saved
  const vmSpecs = type === 'vm-create' ? ((await getJSON('/api/vm/specs').catch(() => ({ specs: [] }))).specs || []) : null;
  // a cloud-init template gets ciStepPanel (template picker, version, per-parameter encoded inputs, and preview) when cloudinitwiz.js is loaded
  const choices = {};
  const hasCi = spec.fields.some((f) => f.name === 'cloudinit');
  const useCiPanel = hasCi && typeof ciStepPanel === 'function';
  if (hasCi && !useCiPanel) {
    const mine = ((await getJSON('/api/cloudinit/templates').catch(() => ({ templates: [] }))).templates || []).filter((t) => !t.builtin);
    choices.cloudinit = Object.assign(mine.map((t) => ({ value: t.name, label: `${t.name}: ${t.summary}` })), { empty: 'Login only', free: 'A name, or a pinned version…' });
  }
  showTab('details');
  const sf = stepFields(spec, edit ? edit.params : preset, { type, host, preset, pickPath, vmSpecs, choices });
  const { read } = sf;
  const fields = [...sf.nodes];
  if (useCiPanel) {
    const at = (name) => spec.fields.findIndex((f) => f.name === name);
    fields[at('cloudinit')] = ciStepPanel(sf, { type, host }).node;
    if (at('cloudinit_values') >= 0) fields[at('cloudinit_values')] = el('span', { hidden: true });
  }
  const msg = el('p', { class: 'st-failed', hidden: true });
  const form = el('form', { class: 'stack card stageform' },
    el('div', { class: 'row' }, el('b', {}, spec.label), text('span', `${spec.group} · ${host}`, 'muted')),
    spec.help ? text('p', spec.help, 'muted small') : '',
    spec.lab ? text('p', `${spec.lab[0].toUpperCase()}${spec.lab.slice(1)}: read the report of a check or dry run before you apply it.`, 'st-warn small') : '',
    spec.destructive ? text('p', 'This step is destructive. The script only does this with --apply --destructive, and the Ansible playbook only with -e storageforge_destructive=true.', 'st-failed small') : '',
    ...fields, msg,
    el('div', { class: 'row end' }, button('Cancel', () => { if (T.sel) renderEditor(); else renderSummary(); }, 'btn ghost sm'),
      el('button', { type: 'submit', class: 'btn pri sm' }, edit ? 'Update task' : 'Stage it')));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const params = read();
    const task = { type, host, params };
    try {   // validate on the server before staging: same rules the script and playbook are built with
      await postJSON('/api/changes/check', { name: 'check', tasks: [task] });
    } catch (err) { msg.hidden = false; msg.textContent = err.message; return; }
    if (edit) Object.assign(edit, { params }); else CH.plan.tasks.push({ id: 't' + Date.now().toString(36), ...task });
    chTouch();
    if (T.sel) renderEditor(); else showTab('changes');
  });
  $('#summary').replaceChildren(form);
  form.querySelector('input, select')?.focus();
}
function stageButtons(doc, n) {
  const acts = stageActions(doc, n);
  return acts.length ? [el('h3', {}, 'Plan a change'), el('div', { class: 'row wrap' },
    ...acts.map((a) => button(a.label, a.run, a.primary ? 'btn sm' : 'btn ghost sm')))] : [];
}
function stageActions(doc, n) {
  const h = doc.host, b = (label, type, preset) => ({ label, run: () => openTask(type, h, preset) });
  const btrfsMounts = [...doc.m.nodes.values()].filter((x) => x.kind === 'mount' && /btrfs/.test(x.sub || ''));
  const out = [];
  if (n.kind === 'disk') {
    const dev = '/dev/' + bare(n.ref.dev);
    out.push(b('Add partition…', 'partition-add', { disk: dev }), b('Partition…', 'partition', { disk: dev }),
      b('Format whole disk…', 'format', { device: dev }), b('Secure wipe drive…', 'drive-wipe', { device: dev }));
    if (btrfsMounts.length) out.push(b('Add to a btrfs pool…', 'btrfs-add', { device: dev, target: btrfsMounts[0].target }));
    out.push(b('New ZFS pool…', 'zfs-pool', { devices: dev }), b('New volume group…', 'lvm-vg', { devices: dev }), b('Add to a volume group…', 'lvm-vg-extend', { device: dev }));
  } else if (n.kind === 'part') {
    const dev = '/dev/' + n.ref.id, uuid = n.ref.uuid, disk = '/dev/' + bare(n.disk || dev.replace(/p?\d+$/, ''));
    out.push(b('Edit partition…', 'partition-edit', { disk, partition: dev }),
      b('Format…', 'format', { device: dev, fstype: n.ref.fs && n.ref.fs !== 'none' ? n.ref.fs : 'ext4' }),
      b('Secure wipe partition…', 'drive-wipe', { device: dev, wipe_table: false }),
      b('Delete partition…', 'partition-delete', { disk, partition: dev }),
      b('Label…', 'label', { target: n.ref.mount || dev, label: n.ref.label || '' }));
    if (!n.ref.mount && n.ref.fs && n.ref.fs !== 'none') out.push(b('Mount…', 'mount', { source: uuid ? 'UUID=' + uuid : dev, fstype: n.ref.fs, options: 'defaults,noatime,nofail' }));
    if (btrfsMounts.length && !n.ref.mount) out.push(b('Add to a btrfs pool…', 'btrfs-add', { device: dev, target: btrfsMounts[0].target }));
  } else if (n.kind === 'pool' && n.ref.type === 'btrfs') {
    const svs = doc.m.edges.filter(([a]) => a === n.key).map(([, c]) => c);
    const mounted = btrfsMounts.find((x) => doc.m.edges.some(([a, c]) => c === x.key && (a === n.key || svs.includes(a))));
    const at = mounted ? mounted.target : '';
    out.push(b('New subvolume…', 'subvolume', { path: at ? at + '/' : '' }),
      b('Convert profile…', 'btrfs-balance', { target: at, data: n.ref.level === 'single' ? 'raid1' : n.ref.level, metadata: n.ref.metaLevel || 'raid1' }),
      b('Add device…', 'btrfs-add', { target: at }), b('Scrub', 'scrub', { target: at }));
  } else if (n.kind === 'pool' && n.ref.type === 'zfs') {
    out.push(b('New dataset…', 'zfs-dataset', { dataset: n.ref.name + '/' }), b('Snapshot…', 'zfs-snapshot', { dataset: n.ref.name, name: new Date().toISOString().slice(0, 10) }),
      b('Send a snapshot…', 'zfs-send', { dataset: n.ref.name }), b('Scrub', 'zfs-scrub', { pool: n.ref.name }));
  } else if (n.kind === 'pool' && n.ref.type === 'lvm') {
    const [vg, lv] = String(n.ref.name || '').split('/');
    out.push(b('New volume…', 'lvm-lv', { vg }), b('Grow…', 'lvm-extend', { vg, lv: lv || '' }), b('Snapshot…', 'lvm-snapshot', { vg, lv: lv || '', name: `${lv || 'lv'}-snap` }));
  } else if (n.kind === 'subvol') {
    const mnt = [...doc.m.nodes.values()].find((x) => x.kind === 'mount' && doc.m.edges.some(([a, c]) => a === n.key && c === x.key));
    const uuid = (n.part && n.part.uuid) || '';
    if (mnt) out.push(b('Snapshot…', 'snapshot', { source: mnt.target, dest: `${mnt.target}/.snapshots/${new Date().toISOString().slice(0, 10)}` }));
    out.push(b('Mount it (again)…', 'mount', { source: uuid ? 'UUID=' + uuid : '', subvol: n.ref.name, fstype: 'btrfs', options: 'noatime,nofail' }));
  } else if (n.kind === 'mount') {
    const btrfs = /btrfs/.test(n.sub || '');
    out.push({ label: 'Browse folders', run: () => browseFolders(h, n.target, n.target), primary: true },
      b('New folder…', 'dir', { path: n.target.replace(/\/$/, '') + '/' }));
    if (btrfs) out.push(b('New subvolume here…', 'subvolume', { path: n.target.replace(/\/$/, '') + '/' }),
      b('Snapshot…', 'snapshot', { source: n.target, dest: `${n.target.replace(/\/$/, '')}/.snapshots/${new Date().toISOString().slice(0, 10)}` }),
      b('Send a snapshot…', 'btrfs-send', { source: `${n.target.replace(/\/$/, '')}/.snapshots/` }));
    const opts = (n.sub || '').split(' · ')[1] || '';
    out.push(b('Mount options…', 'mount-options', { target: n.target, options: opts }), b('Unmount…', 'unmount', { target: n.target }));
  }
  return out;
}
/* tasks staged on a box: planned boxes are their task; a mount also owns what is staged inside it */
function stagedOn(doc, n) {
  const mounts = [...doc.m.nodes.values()].filter((x) => x.kind === 'mount').map((x) => x.target);
  return tasksOn(doc.host).filter((t) => {
    const p = t.params || {};
    if (n.plannedPath) return ['subvolume', 'snapshot'].includes(t.type) && (p.path || p.dest) === n.plannedPath;
    if (n.kind === 'mount' && n.planned) return t.type === 'mount' && p.target === n.target;
    if (n.kind === 'mount') {
      if (t.type === 'unmount' || t.type === 'mount') return t.type === 'unmount' && p.target === n.target;
      const path = p.path || p.archive || p.dest || p.target || p.source;
      return !!path && path.startsWith('/') && !path.startsWith('/dev/') && containing(path, mounts) === n.target;
    }
    if (n.kind === 'disk' || n.kind === 'part') {
      const dev = bare(p.partition || p.device || p.disk || (String(p.target || '').startsWith('/dev/') ? p.target : ''));
      return !!dev && (n.key === 'part:' + dev || n.key === 'disk:' + dev);
    }
    return false;
  });
}
function unstage(t) {
  const i = CH.plan.tasks.indexOf(t);
  if (i < 0) return;
  CH.plan.tasks.splice(i, 1);
  chTouch();
  if (!$('#tab-changes').hidden) renderChanges();
}
function folderActions(host, full, btrfs) {
  const go = (type, preset) => () => openTask(type, host, preset);
  return [{ label: 'Rename or move…', run: go('rename', { path: full, dest: full }) },
    { label: 'Move to trash', run: go('trash', { path: full }) },
    { label: 'Securely delete…', run: go('secure-delete', { path: full }) },
    { label: 'Owner and permissions…', run: go('perms', { path: full }) },
    { label: 'Link to it from…', run: go('symlink', { path: '', target: full }) },
    { label: 'Compress to archive…', run: go('archive', { path: full, dest: `${full}.tar.zst`, codec: 'zstd-ultra', verify: true }) },
    ...(btrfs ? [{ label: 'Turn into a subvolume', run: go('to-subvolume', { path: full }) },
      { label: 'Snapshot (if a subvolume)…', run: go('snapshot', { source: full, dest: full + '-snap' }) }] : []),
    { label: 'Archive via another host / CPU agent (Moves)…', run: () => archiveFrom(host, full, 'worker') },
    { label: 'Copy to another disk (Moves)…', run: () => moveFrom(host, full) }];
}

/* ── folder browser: look around inside a mount and stage file changes ── */
async function browseFolders(host, path, mountTarget) {
  showTab('details');
  const box = el('div', { class: 'stack card' }, text('p', 'Reading the index…', 'muted'));
  $('#summary').replaceChildren(box);
  let r;
  try { r = await getJSON(`/api/browse?host=${encodeURIComponent(host)}&path=${encodeURIComponent(path)}`); }
  catch (err) { box.replaceChildren(text('p', err.message, 'st-failed')); return; }
  const staged = tasksOn(host);
  const markFor = (p) => {
    const marks = [];
    for (const t of staged) {
      const q = t.params;
      if ((t.type === 'trash') && q.path === p) marks.push('to trash');
      if (t.type === 'rename' && q.path === p) marks.push('→ ' + q.dest);
      if (t.type === 'archive' && q.path === p) marks.push('archive → ' + q.dest);
      if (t.type === 'rename' && q.dest === p) marks.push('← ' + q.path);
      if (t.type === 'perms' && q.path === p) marks.push('owner/mode');
      if (t.type === 'to-subvolume' && q.path === p) marks.push('→ subvolume');
      if (t.type === 'symlink' && q.target === p) marks.push('linked from ' + q.path);
    }
    return marks;
  };
  const btrfs = /btrfs/.test(((T.docs.get(host) || {}).m?.nodes.get('mnt:' + mountTarget) || {}).sub || '');
  const base = r.path === '/' ? '' : r.path;
  const planned = staged.filter((t) => ['dir', 'subvolume', 'snapshot'].includes(t.type) && dirOf(t.params.path || t.params.dest || '') === r.path)
    .map((t) => ({ name: (t.params.path || t.params.dest).split('/').pop(), planned: t.type }));
  const rows = [...r.dirs.map((d) => ({ ...d })), ...planned.filter((p) => !r.dirs.some((d) => d.name === p.name))];
  const menu = (full) => {
    const acts = folderActions(host, full, btrfs);
    const s = el('select', { 'aria-label': `Change ${full}`, class: 'act' }, new Option('Change…', ''), ...acts.map((a, i) => new Option(a.label, i)));
    s.addEventListener('change', () => { const a = acts[s.value]; s.value = ''; if (a) a.run(); });
    return s;
  };
  const rowMenu = (d, full) => () => [{ heading: full },
    d.mount || d.planned ? null : { label: 'Open', run: () => browseFolders(host, full, mountTarget) },
    { label: 'Largest files in it', run: () => runSearch({ under: full, host, size_gt: '1MiB', sort: 'size', desc: '1' }) },
    ...(d.planned || d.mount ? [] : ['-', { heading: 'Plan a change' }, ...folderActions(host, full, btrfs)]),
    ...staged.filter((t) => [t.params.path, t.params.dest, t.params.target].includes(full)).flatMap((t) =>
      [{ label: `Edit: ${taskTitle(t)}`, run: () => openTask(t.type, host, {}, t) }, { label: `Unstage: ${taskTitle(t)}`, danger: true, run: () => { unstage(t); browseFolders(host, r.path, mountTarget); } }]),
    '-', { label: 'Copy path', run: () => copyText(full) }];
  const up = r.path !== mountTarget && r.path !== '/' ? r.path.replace(/\/[^/]*$/, '') || '/' : null;
  box.replaceChildren(
    el('div', { class: 'row' }, el('b', { class: 'mono' }, `${host}:${r.path}`),
      r.size ? text('span', `${fmtBytes(r.size.bytes)} · ${r.size.files.toLocaleString()} files`, 'muted') : ''),
    el('div', { class: 'row' }, up ? button('↑ Up', () => browseFolders(host, up, mountTarget), 'btn ghost sm') : '',
      button('+ New folder here', () => openTask('dir', host, { path: base + '/' }), 'btn ghost sm'),
      btrfs ? button('+ New subvolume here', () => openTask('subvolume', host, { path: base + '/' }), 'btn ghost sm') : '',
      button('Back to the box', () => { if (T.sel) renderEditor(); else renderSummary(); }, 'btn ghost sm')),
    el('ul', { class: 'fbrowse' }, ...rows.map((d) => {
      const full = `${base}/${d.name}`;
      const marks = d.planned ? [`planned ${d.planned === 'dir' ? 'folder' : d.planned}`] : markFor(full);
      const li = el('li', { class: marks.length ? 'staged' : '' },
        d.mount || d.planned ? el('span', { class: 'n mono' }, d.name) : button(d.name, () => browseFolders(host, full, mountTarget), 'n mono link'),
        text('span', d.mount ? `${d.mount} mount` : d.bytes ? fmtBytes(d.bytes) : '', 's'),
        marks.length ? text('span', marks.join(' · '), 'mark') : '',
        d.planned || d.mount ? '' : menu(full));
      li._menu = rowMenu(d, full);
      return li;
    })),
    rows.length ? '' : text('p', r.indexed ? 'No subfolders.' : 'This mount was not indexed.', 'muted'));
}

/* ── stage bar and the Changes tab ───────────────────────────────── */
function renderStageBar() {
  const bar = $('#stagebar');
  if (!bar) return;
  const isRan = CH.plan.ran_at && !CH.dirty;
  const n = isRan ? 0 : CH.plan.tasks.length;
  if (typeof fmDrawStaged === 'function') fmDrawStaged();
  bar.hidden = !n || T.mode === 'tasks';
  if (!n) return;
  bar.replaceChildren(text('span', `${CH.plan.name || 'Unnamed plan'} · ${n} staged change${n === 1 ? '' : 's'}${CH.dirty ? ' (not saved)' : ''}`),
    button('Review', () => showTab('changes'), 'btn pri sm'));
}
async function loadChanges(selectId) {
  try {
    await chTypes();
    CH.plans = (await getJSON('/api/changes')).plans;
    if (selectId) {
      const got = await getJSON(`/api/changes/${selectId}`);
      const titles = (got.tasks || []).map((t) => t.title);
      got.tasks = (got.tasks || []).map(({ title, ...t }) => t);     // the title belongs to these params: kept apart, not saved back
      chLearnTitles(got.tasks, titles);
      CH.plan = got;
      CH.dirty = false;
      chKeep();
    } else if (CH.plan.id) {
      const match = CH.plans.find((x) => String(x.id) === String(CH.plan.id));
      if (match) {
        CH.plan.ran_at = match.ran_at;
        if (match.ran_at && !CH.dirty) {
          CH.plan = { name: '', tasks: [] };
          CH.dirty = false;
          CH.result = null;
          chKeep();
          renderStageBar();
          if (T.mode === 'topo') renderTopo();
        }
      }
    }
  } catch (err) { $('#changesbox').replaceChildren(text('p', err.message, 'st-failed')); return; }
  renderChanges();
  const link = window.CHANGES_LINK_STAGE;
  window.CHANGES_LINK_STAGE = null;
  if (!link) return;
  const stage = chStageLink(link, CH.types);
  if (stage && can('plans.edit')) openTask(stage.type, stage.host);
  else notify(stage ? 'Your account cannot edit change plans.' : 'That link does not name a platform action to stage.', 'error');
}
/* A stage link from another page (Admin, Connections: /#/topo/changes?stage=TYPE&target=api:NAME, router.js) opens that step's form.
   Only a step that runs through a platform connection (platform_api in /api/changes/types), on an api:NAME host, is opened: a link
   cannot open the form of any other step, or point one at a host. */
function chStageLink(link, types) {
  if (!link || typeof link.type !== 'string' || typeof link.host !== 'string' || !types) return null;
  if (!Object.hasOwn(types, link.type) || !types[link.type].platform_api) return null;
  if (!/^api:[a-z0-9][a-z0-9-]{0,39}$/.test(link.host)) return null;
  return { type: link.type, host: link.host };
}
/* an apply ended: a plan that finished is no longer staged, and moves to "Already ran" in the picker */
async function chApplied(id) {
  try { CH.plans = (await getJSON('/api/changes')).plans; } catch { return; }
  const ran = CH.plans.find((x) => String(x.id) === String(id))?.ran_at;
  if (ran && String(CH.plan.id) === String(id) && !CH.dirty) {
    CH.plan = { name: '', tasks: [] };
    CH.dirty = false;
    CH.result = null;
    chKeep();
    renderStageBar();
    if (T.mode === 'topo') renderTopo();
  }
  renderChanges();
}
async function chUnstage() {
  if (CH.plan.id && (CH.result?.all_done || CH.plan.ran_at)) {
    try { await postJSON(`/api/changes/${CH.plan.id}/ran`, {}); } catch { /* ignore */ }
  }
  CH.plan = { name: '', tasks: [] };
  CH.dirty = false;
  CH.result = null;
  chKeep();
  renderStageBar();
  if (T.mode === 'topo') renderTopo();
  renderChanges();
  chMsg('Plan unstaged.', 'st-ok');
}
function renderChanges() {
  const p = CH.plan;
  const planOption = (x) => new Option(`${x.name} (${x.tasks})${x.ran_at ? ` · ran ${stamp(x.ran_at)}` : ''}`, x.id);
  const ran = CH.plans.filter((x) => x.ran_at);
  const pick = el('select', { 'aria-label': 'Change plan', onchange: async () => {
    if (CH.dirty && p.tasks.length && !(await confirmDialog({ title: 'Leave this plan?', body: 'Its unsaved changes are lost.', confirm: 'Leave', danger: true }))) { pick.value = p.id || ''; return; }
    CH.result = null;
    if (pick.value) await loadChanges(pick.value); else { CH.plan = { name: '', tasks: [] }; CH.dirty = false; chKeep(); renderChanges(); renderStageBar(); }
  } }, new Option('New plan…', ''), ...CH.plans.filter((x) => !x.ran_at).map(planOption),
    ran.length ? el('optgroup', { label: 'Already ran' }, ...ran.map(planOption)) : '');
  pick.value = p.id || '';
  const name = el('input', { type: 'text', placeholder: 'plan name, e.g. Reorganise raid01', 'aria-label': 'Plan name',
    onchange: () => { p.name = name.value.trim(); chTouch(); } });
  name.value = p.name || '';
  const res = CH.result;
  const move = (i, j) => { [p.tasks[i], p.tasks[j]] = [p.tasks[j], p.tasks[i]]; chTouch(); renderChanges(); };
  const list = el('ol', { class: 'chtasks' }, ...p.tasks.map((t, i) => {
    const r = res && res.tasks[i];
    const confirmTarget = t.params.partition || t.params.device || t.params.disk || t.params.devices || t.params[CH.types?.[t.type]?.confirm_of];
    const worst = r ? (r.items.some((x) => x.level === 'crit') ? 'crit' : r.items.some((x) => x.level === 'warn') ? 'warn' : 'ok') : '';
    const li = el('li', { class: `card ${worst ? 'lv-border-' + worst : ''}` },
      el('div', { class: 'row' }, el('b', {}, `${i + 1}. ${taskTitle(t)}`),
        el('span', { class: 'row tools' },
          i ? button('↑', () => move(i, i - 1), 'btn ghost sm') : '',
          i < p.tasks.length - 1 ? button('↓', () => move(i, i + 1), 'btn ghost sm') : '',
          button('Edit', () => openTask(t.type, t.host, {}, t), 'btn ghost sm'),
          button('Remove', () => { p.tasks.splice(i, 1); chTouch(); renderChanges(); }, 'btn ghost sm danger'))),
      text('span', `${t.host}${(CH.types && CH.types[t.type] && CH.types[t.type].destructive) ? ' · destructive' : ''}${t.note ? ' · ' + t.note : ''}`, 'muted small'),
      // drive tasks staged from a planner design arrive unconfirmed: the server refuses them until the device is typed
      CH.types?.[t.type]?.destructive && confirmTarget && t.params.confirm !== confirmTarget
        ? text('p', `Not confirmed: Edit it and type ${confirmTarget} again. Until then the plan can't be checked or saved.`, 'st-failed small') : '',
      r ? el('ul', { class: 'mvcheck' }, ...r.items.map((x) => el('li', { class: `lv-${x.level}` }, x.text))) : '');
    li._menu = () => [{ heading: `${i + 1}. ${taskTitle(t)}` }, { label: 'Edit…', run: () => openTask(t.type, t.host, {}, t) },
      { label: 'Move up', disabled: !i, run: () => move(i, i - 1) }, { label: 'Move down', disabled: i === p.tasks.length - 1, run: () => move(i, i + 1) },
      { label: 'Move to the top', disabled: !i, run: () => { p.tasks.unshift(...p.tasks.splice(i, 1)); chTouch(); renderChanges(); } },
      { label: 'Duplicate', run: () => { p.tasks.splice(i + 1, 0, { ...structuredClone(t), id: 't' + Date.now().toString(36) }); chTouch(); renderChanges(); } },
      { label: `Show ${t.host} in the topology`, run: async () => {
        if (T.mode !== 'topo') { setMode('topo', false); await loadDesigns(); }
        focusHost(t.host);
      } },
      '-', { label: 'Remove', danger: true, run: () => { p.tasks.splice(i, 1); chTouch(); renderChanges(); } }];
    return li;
  }));
  const msg = el('p', { id: 'chmsg', class: 'muted', hidden: true });
  $('#changesbox').replaceChildren(
    el('div', { class: 'row' }, pick, name),
    p.ran_at && !CH.dirty ? text('p', `This plan ran on ${stamp(p.ran_at)}. Deploying it again is safe: tasks already done are left alone.`, 'st-ok small') : '',
    res?.all_done ? el('div', { class: 'card row wrap' },
      text('b', 'All changes in this plan already exist on the hosts.', 'st-ok'),
      button('Unstage plan', chUnstage, 'btn sm pri')) : '',
    p.tasks.length ? list : text('p', 'No changes staged. In the topology, select a disk, partition, pool, subvolume or mount and use "Plan a change", or browse a mount\'s folders.', 'muted'),
    res ? el('p', { class: res.crit ? 'st-failed' : res.warn ? 'st-running' : 'st-ok' }, `${res.crit} critical · ${res.warn} warning${res.warn === 1 ? '' : 's'}`) : '',
    el('div', { class: 'row end wrap' },
      p.id ? button('Delete plan', chDelete, 'btn ghost sm danger') : '',
      p.tasks.length ? button('Unstage', chUnstage, 'btn ghost sm') : '',
      button('Check', chCheck, 'btn sm'), button(CH.dirty ? 'Save*' : 'Save', chSave, 'btn sm'),
      button('Ansible playbook', () => chDownload('ansible'), 'btn sm'), button('Bash script', () => chDownload('script'), 'btn sm'),
      button('Deploy…', async () => {
        const id = CH.dirty || !CH.plan.id ? await chSave() : CH.plan.id;
        if (id) startDeploy('changes', id, 'report', `change plan "${CH.plan.name}"`);
      }, 'btn pri sm')),
    msg,
    el('details', { class: 'mvhelp' }, el('summary', {}, 'How to run it'),
      text('p', 'Bash: ./changes-<plan>.sh reports what is already done, what would change and what is blocked. sudo … --apply makes the changes in order and stops at the first failure; drive tasks also need --destructive. Add --host user@host to run it on that machine. Ansible: ansible-playbook -i inventory.ini changes-<plan>.yml --check --diff first; drive tasks need -e storageforge_destructive=true. The inventory lines are at the top of the playbook.', 'muted')));
}
function chMsg(text_, cls = 'st-failed') { const m = $('#chmsg'); if (m) { m.hidden = false; m.textContent = text_; m.className = cls; } }
async function chCheck() {
  try {
    CH.result = await (await postJSON('/api/changes/check', { ...CH.plan, name: CH.plan.name || 'unnamed' })).json();
    chLearnTitles(CH.plan.tasks, (CH.result.tasks || []).map((r) => r.title));
    renderChanges();
  }
  catch (err) { chMsg(err.message); }
}
async function chSave() {
  const p = CH.plan;
  if (!p.name) { chMsg('Give the plan a name first'); return null; }
  try {
    const r = p.id ? await (await api(`/api/changes/${p.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(p) })).json()
      : await (await postJSON('/api/changes', p)).json();
    await loadChanges(r.id); renderStageBar(); chMsg('Saved.', 'st-ok');
    return r.id;
  } catch (err) { chMsg(err.message); return null; }
}
async function chDownload(kind) {
  const id = CH.dirty || !CH.plan.id ? await chSave() : CH.plan.id;
  if (!id) return;
  try {
    const res = await api(`/api/changes/${id}/${kind}`);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(await res.blob());
    a.download = (res.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/)?.[1] || `changes.${kind === 'script' ? 'sh' : 'yml'}`;
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    chMsg(`Downloaded ${a.download}.`, 'st-ok');
  } catch (err) { chMsg(err.message); }
}
async function chDelete() {
  if (!(await confirmDialog({ title: `Delete the plan “${CH.plan.name}”?`, body: 'Downloaded scripts keep working.', confirm: 'Delete plan', danger: true, typed: CH.plan.name }))) return;
  try { await api(`/api/changes/${CH.plan.id}`, { method: 'DELETE' }); CH.plan = { name: '', tasks: [] }; CH.dirty = false; chKeep(); renderStageBar(); loadChanges(); }
  catch (err) { chMsg(err.message); }
}

/* ── copy a host onto another (docs/host-migration.md) ──────────────
   Preview builds the plans and lists what is at risk, worst first. Saving needs every risk ticked, and the target's name
   typed when one destroys data: the server refuses (409) a risk that was not accepted, so nothing is saved unseen. */
async function cloneForm(source) {
  showTab('details');
  const hosts = [...$('#host').options].map((o) => o.value).filter((h) => h && h !== source);
  const target = el('select', {}, new Option('(choose)', ''), ...hosts.map((h) => new Option(h, h)));
  const files = el('select', {}, new Option('No user files', 'none'), new Option('Folders only: owners and modes, no files', 'structure'), new Option('Everything', 'all'));
  const folders = el('input', { type: 'text', class: 'mono', placeholder: '/srv/data,/home/ana (instead of the choice above)', autocomplete: 'off', spellcheck: 'false' });
  // map puts a source mount on a disk of the target (clone._storage), which it partitions and formats: it is not a path rename
  const mapIn = el('input', { type: 'text', class: 'mono', placeholder: '/srv=/dev/sdb, /data=/dev/nvme1n1', autocomplete: 'off', spellcheck: 'false' });
  const skipIn = el('input', { type: 'text', class: 'mono', placeholder: 'e.g. vim, docker-ce', autocomplete: 'off', spellcheck: 'false' });
  const mode = el('select', {}, new Option('Test copy: its own name, nothing it can write to', 'test'), new Option('Migration: it takes over later', 'migrate'));
  const tick = (label, on = true) => { const i = el('input', { type: 'checkbox' }); i.checked = on; return [i, el('label', { class: 'check' }, i, label)]; };
  const [pk, pkL] = tick('Packages'), [ac, acL] = tick('Accounts'), [sh, shL] = tick('Share files'), [sn, snL] = tick('Snapshot before and after'), [sv, svL] = tick('Systemd services');     // on, as the API and the command line default
  const out = el('div', { class: 'stack' });
  const parseMap = () => Object.fromEntries(mapIn.value.split(',').map((x) => x.trim()).filter(Boolean).map((p) => p.split('=').map((s) => s.trim())).filter(([a, b]) => a && b));
  const go = async (save, accept = []) => {
    if (!target.value) { out.replaceChildren(text('p', 'Choose the host to copy onto.', 'st-failed')); return null; }
    const list = folders.value.split(',').map((x) => x.trim()).filter(Boolean);
    const skip = skipIn.value.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean).join(',');
    const map = parseMap();
    const body = { source, target: target.value, files: list.length ? list : files.value, mode: mode.value, packages: pk.checked, accounts: ac.checked, shares: sh.checked, snapshots: sn.checked, services: sv.checked, ...(Object.keys(map).length ? { map } : {}), ...(skip ? { skip } : {}), accept };
    return (await postJSON(save ? '/api/clone' : '/api/clone/preview', body)).json();
  };
  const show = (b) => {
    const risks = b.risks.filter((r) => r.level !== 'note');
    const boxes = risks.map((r) => { const i = el('input', { type: 'checkbox' }); i.dataset.id = r.id; return [r, i]; });
    const destroys = risks.some((r) => r.destroys);
    const typed = el('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: 'false', placeholder: b.target, 'aria-label': `Type ${b.target} to confirm` });
    const save = el('button', { type: 'button', class: 'btn pri sm', disabled: true }, 'Save the plans');
    const ready = () => { save.disabled = !(boxes.every(([, i]) => i.checked) && (!destroys || typed.value.trim() === b.target)); };
    boxes.forEach(([, i]) => i.addEventListener('change', ready)); typed.addEventListener('input', ready);
    save.addEventListener('click', async () => {
      try {
        const r = await go(true, boxes.map(([, i]) => i.dataset.id));
        const s = r.saved;
        out.replaceChildren(text('p', `Saved: change plan #${s.changes}` + (s.files ? `, move plan #${s.files} for files` : '') + (s.after ? `, change plan #${s.after} for the snapshot after` : '')
          + '. Run them in that order from Changes and Moves: each reports first, and formatting also needs --destructive.', 'st-ok'));
      } catch (err) { out.prepend(text('p', err.body?.open ? `Not accepted yet: ${err.body.open.join(', ')}` : err.message, 'st-failed')); }
    });
    const tasks = (b.plans.changes?.tasks || []).map((t) => el('li', {}, taskTitle(t), t.host !== b.target ? text('span', ` (on ${t.host})`, 'muted') : ''));
    out.replaceChildren(
      el('h3', {}, 'Data at risk'),
      risks.length ? el('ul', { class: 'stack' }, ...boxes.map(([r, i]) => el('li', {}, el('label', { class: 'check' }, i,
        text('b', r.level === 'crit' ? 'Critical: ' : 'Warning: ', r.level === 'crit' ? 'st-failed' : 'st-running'), r.text)))) : text('p', 'Nothing in these plans deletes or overwrites data.', 'st-ok'),
      destroys ? el('label', { class: 'field col' }, el('span', {}, `Something here destroys data. Type ${b.target} to confirm`), typed) : '',
      el('h3', {}, `The copy, on ${b.target}`), el('ol', {}, ...tasks),
      b.plans.files ? text('p', `Then a Moves plan copies ${b.paths.join(', ')}${b.files === 'structure' ? ' (folders only)' : ''}. It never deletes.`, 'muted small') : '',
      ...(b.not_carried.length ? [el('h3', {}, 'Not copied'), el('ul', {}, ...b.not_carried.map((n) => el('li', {}, n)))] : []),
      ...(b.notes.length ? [el('ul', { class: 'muted small' }, ...b.notes.map((n) => el('li', {}, n)))] : []),
      el('div', { class: 'row end' }, save));
    ready();
  };
  const preview = el('button', { type: 'button', class: 'btn pri sm' }, 'Preview');
  preview.addEventListener('click', async () => { try { const b = await go(false); if (b) show(b); } catch (err) { out.replaceChildren(text('p', err.message, 'st-failed')); } });
  const compareBtn = button('Compare hosts', async () => {
    if (!target.value) { out.replaceChildren(text('p', 'Choose a target host first.', 'st-failed')); return; }
    try {
      const r = await getJSON(`/api/clone/report?source=${encodeURIComponent(source)}&target=${encodeURIComponent(target.value)}`);
      out.replaceChildren(el('h3', {}, `Comparison: ${r.source} → ${r.target}`), ...cloneReportView(r));
    } catch (err) { out.replaceChildren(text('p', err.message, 'st-failed')); }
  }, 'btn ghost sm');
  const cutoverBtn = button('Stage cutover…', async () => {
    if (!target.value) { out.replaceChildren(text('p', 'Choose a target host first.', 'st-failed')); return; }
    if (!(await confirmDialog({ title: `Stage migration cutover ${source} → ${target.value}?`, confirm: 'Save cutover plan', body: 'Saves the plans that switch over, in order: stop the services on this host, copy the files again for what changed, start the services on the target. Nothing runs until you deploy them.' }))) return;
    try {
      const r = await (await postJSON('/api/clone/cutover', { source, target: target.value })).json();
      out.replaceChildren(text('p', 'Saved. Run these in this order, each from its own panel; each reports first:', 'st-ok'),
        el('ol', {}, ...r.order.map((o) => text('li', `${o.kind === 'moves' ? 'Moves' : 'Change'} plan #${o.id} “${o.name}”: ${o.what}`))),
        text('p', r.plan.notes, 'muted small'));
    } catch (err) { out.replaceChildren(text('p', err.message, 'st-failed')); }
  }, 'btn ghost sm');
  const imageBtn = button('Disk image…', async () => {
    const f = await formDialog({ title: `Image ${source} disk into a VM image`, body: 'Builds a change plan running qemu-img convert (from an LVM snapshot when possible).',
      fields: [
        { name: 'source_dev', label: 'Source block device or LV', value: '/dev/vda', required: true },
        { name: 'dest', label: 'Output image path', value: `/var/lib/libvirt/images/${source}.qcow2`, required: true },
        { name: 'format', label: 'Format (qcow2 or raw)', value: 'qcow2', validate: (v) => (['qcow2', 'raw'].includes(v.trim()) ? '' : 'qcow2 or raw') },
        { name: 'fix_boot', label: 'Add virtio initramfs drivers (yes or no)', value: 'yes', validate: (v) => (['yes', 'no'].includes(v.trim().toLowerCase()) ? '' : 'yes or no') },
      ], confirm: 'Save image plan' });
    if (!f) return;
    try {
      const r = await (await postJSON('/api/clone/image', { source, source_dev: f.source_dev.trim(), dest: f.dest.trim(), format: f.format.trim(), fix_boot: f.fix_boot.trim().toLowerCase() !== 'no' })).json();
      out.replaceChildren(text('p', `Saved disk-image change plan #${r.plan_id} (${r.dest}). Open it in Changes to review and deploy.`, 'st-ok'));
    } catch (err) { out.replaceChildren(text('p', err.message, 'st-failed')); }
  }, 'btn ghost sm');
  $('#summary').replaceChildren(el('div', { class: 'stack card stageform' },
    el('div', { class: 'row' }, el('b', {}, `Copy ${source} onto another host`)),
    text('p', 'Builds ordinary plans: nothing runs until you run them, and each reports first. The target must be scanned: a new VM from "Create a VM here", or a freshly installed machine.', 'muted small'),
    el('label', { class: 'field col' }, el('span', {}, 'Onto'), target), el('label', { class: 'field col' }, el('span', {}, 'User files'), files),
    el('label', { class: 'field col' }, el('span', {}, 'Or these folders'), folders),
    el('label', { class: 'field col' }, el('span', {}, 'Put mounts on target disks (optional; each disk is partitioned and formatted)'), mapIn),
    el('label', { class: 'field col' }, el('span', {}, 'Leave out packages (optional)'), skipIn),
    el('label', { class: 'field col' }, el('span', {}, 'For'), mode),
    el('div', { class: 'row wrap' }, pkL, acL, shL, snL, svL),
    el('div', { class: 'row wrap end' }, compareBtn, cutoverBtn, imageBtn, preview), out));
  target.focus();
}

/* What clone.report returns, in words: the packages one host has and the other lacks, what changed in the target's
   configuration between its first and latest record, and which services a copy starts and which it leaves out. */
function cloneReportView(r) {
  const names = (xs, max = 40) => (xs.length > max ? `${xs.slice(0, max).join(', ')} and ${xs.length - max} more` : xs.join(', '));
  const pk = r.packages, parts = [el('h4', {}, 'Packages')];
  if (!pk) parts.push(text('p', 'One of the hosts has no package list: scan it again with this version.', 'muted small'));
  else {
    const rows = [];
    if (!pk.comparable) rows.push(text('li', 'Different package managers: their package names cannot be compared.', 'muted'));
    else {
      rows.push(text('li', pk.only_a.length ? `Only on ${r.source} (${pk.only_a.length}): ${names(pk.only_a)}` : `Everything on ${r.source} is on ${r.target} too (${pk.both} packages).`, pk.only_a.length ? 'st-running' : 'st-ok'));
      if (pk.only_b.length) rows.push(text('li', `Only on ${r.target} (${pk.only_b.length}): ${names(pk.only_b)}`));
    }
    if (!pk.same_distro) rows.push(text('li', 'The two hosts run different distributions or releases.', 'st-running'));
    for (const [k, what] of [['flatpak_only_a', 'Flatpak apps'], ['snap_only_a', 'Snaps'], ['repos_only_a', 'Repositories']]) {
      if ((pk[k] || []).length) rows.push(text('li', `${what} only on ${r.source}: ${names(pk[k])}`, 'st-running'));
    }
    parts.push(el('ul', { class: 'small' }, ...rows));
  }
  parts.push(el('h4', {}, `Configuration changes on ${r.target}`));
  parts.push((r.config_diffs || []).length
    ? el('div', { class: 'stack' }, ...r.config_diffs.map((d) => el('details', {}, el('summary', {}, `${d.name} (${d.lines.length + (d.more || 0)} lines)`),
      text('pre', d.lines.join('\n') + (d.more ? `\n… ${d.more} more lines` : ''), 'small mono'))))
    : text('p', `No change recorded: ${r.target} has fewer than two configuration records.`, 'muted small'));
  parts.push(el('h4', {}, 'Services'));
  const expected = r.services_expected || [], excluded = r.services_excluded || [];
  parts.push(el('ul', { class: 'small' },
    text('li', expected.length ? `The copy starts (${expected.length}): ${names(expected)}` : `The copy starts no services of ${r.source}.`),
    ...excluded.map((s) => text('li', `Left out: ${s.unit}, ${s.why}`, 'muted'))));
  return parts;
}

/* ── Partition manager, secure format, drive wipe and file secure delete ── */
async function openPartitionManager(initialHost = null) {
  const dlg = el('dialog', { class: 'pmdlg', 'aria-label': 'Partition Manager and Secure Erase' });
  const close = () => { dlg.close(); dlg.remove(); };
  const body = el('div', { class: 'stack' }, text('p', 'Reading disks…', 'muted'));
  const hostSel = el('select', { 'aria-label': 'Host' });
  dlg.append(
    el('div', { class: 'row' },
      el('h2', {}, 'Partition Manager'),
      el('label', { class: 'field' }, el('span', {}, 'Host'), hostSel),
      el('span', { class: 'grow' }),
      button('Close', close, 'btn ghost sm')),
    body,
  );
  dlg.addEventListener('cancel', (ev) => { ev.preventDefault(); close(); });
  document.body.append(dlg);
  dlg.showModal();

  let hostsData = [];
  try {
    const r = await getJSON('/api/disks');
    hostsData = r.hosts || [];
  } catch (err) {
    body.replaceChildren(text('p', err.message, 'st-failed'));
    return;
  }
  if (!hostsData.length) {
    body.replaceChildren(text('p', 'No scanned hosts with disk inventory yet.', 'muted'));
    return;
  }
  const pick = (initialHost && hostsData.some((h) => h.host === initialHost)) ? initialHost : hostsData[0].host;
  hostSel.replaceChildren(...hostsData.map((h) => new Option(h.host, h.host)));
  hostSel.value = pick;

  const stage = (type, host, preset) => () => { close(); openTask(type, host, preset); };

  function draw() {
    const entry = hostsData.find((h) => h.host === hostSel.value) || hostsData[0];
    const h = entry.host;
    const cards = entry.disks.map((d) => {
      const segs = d.parts.map((p) => {
        const w = Math.max(4, p.pct || 0);
        const lbl = `${p.name} · ${p.fs || 'raw'} · ${fmtBytes(p.size)}`;
        const btn = el('button', { type: 'button', class: 'pm-seg', style: `flex:${w} 0 auto`, title: lbl,
          onclick: stage('partition-edit', h, { disk: d.dev, partition: p.dev }) }, `${p.name}${p.fs ? ' (' + p.fs + ')' : ''}`);
        return btn;
      });
      if (d.free_bytes > 0 || !d.parts.length) {
        const fw = d.size ? Math.max(6, Math.round(d.free_bytes * 100 / d.size)) : 100;
        segs.push(el('div', { class: 'pm-free', style: `flex:${fw} 0 auto` }, `${fmtBytes(d.free_bytes)} unallocated`));
      }
      const tbl = d.parts.length ? el('table', { class: 'pm-tbl' },
        el('thead', {}, el('tr', {}, el('th', {}, 'Partition'), el('th', {}, 'Size'), el('th', {}, 'Filesystem'), el('th', {}, 'Label'), el('th', {}, 'Mount / Member'), el('th', {}, 'Actions'))),
        el('tbody', {}, ...d.parts.map((p) => el('tr', {},
          el('td', { class: 'mono' }, p.dev),
          el('td', { class: 'mono' }, fmtBytes(p.size)),
          el('td', { class: 'mono' }, p.fs || '—'),
          el('td', { class: 'mono' }, p.label || '—'),
          el('td', { class: 'mono' }, p.mount || (p.member ? `pool: ${p.member}` : '—')),
          el('td', { class: 'row' },
            button('Edit', stage('partition-edit', h, { disk: d.dev, partition: p.dev }), 'btn ghost sm'),
            button('Format', stage('format', h, { device: p.dev, fstype: p.fs || 'ext4' }), 'btn ghost sm'),
            button('Secure format', stage('format', h, { device: p.dev, fstype: p.fs || 'ext4', wipe: true, secure_wipe: 'zero' }), 'btn ghost sm'),
            button('Secure wipe', stage('drive-wipe', h, { device: p.dev, method: 'zero', wipe_table: false }), 'btn ghost sm'),
            button('Delete', stage('partition-delete', h, { disk: d.dev, partition: p.dev }), 'btn ghost sm danger'))))))
        : text('p', 'No partitions on this drive.', 'muted small');

      return el('section', { class: 'pm-disk stack' },
        el('div', { class: 'row wrap' },
          el('b', { class: 'mono' }, d.dev),
          text('span', `${d.model || 'Disk'} · ${fmtBytes(d.size)} · ${d.table ? d.table.toUpperCase() : 'no table'}${d.media ? ' · ' + d.media : ''}${d.member ? ' · member: ' + d.member : ''}`, 'muted small'),
          el('span', { class: 'grow' }),
          button('+ Create partition', stage('partition-add', h, { disk: d.dev }), 'btn sm'),
          button('New 1-part table', stage('partition', h, { disk: d.dev }), 'btn ghost sm'),
          button('Secure format drive', stage('format', h, { device: d.dev, fstype: 'ext4', wipe: true, secure_wipe: 'zero' }), 'btn ghost sm'),
          button('Secure wipe drive', stage('drive-wipe', h, { device: d.dev, method: 'zero', wipe_table: true }), 'btn ghost sm danger')),
        el('div', { class: 'pm-bar' }, ...segs),
        tbl);
    });

    const fpath = el('input', { type: 'text', class: 'mono grow', placeholder: '/path/to/file-or-folder', 'aria-label': 'Path to securely delete', autocomplete: 'off', spellcheck: 'false' });
    const fdel = el('section', { class: 'pm-disk stack' },
      el('b', {}, 'Securely delete a file or folder'),
      text('p', 'Overwrites active file blocks (shred/dd) and permanently unlinks the path, bypassing .storageforge-trash.', 'muted small'),
      el('div', { class: 'row wrap' },
        fpath,
        typeof pickPath === 'function' ? button('Browse…', async () => { const p = await pickPath(h, fpath.value || '/', { title: 'Pick a file or folder', pick: 'any', label: 'Use this folder' }); if (p) fpath.value = p; }, 'btn ghost sm') : '',
        button('Securely delete…', () => { const p = fpath.value.trim(); close(); openTask('secure-delete', h, p ? { path: p } : {}); }, 'btn ghost sm danger')));

    body.replaceChildren(...(cards.length ? cards : [text('p', `No physical disks found on ${h}.`, 'muted')]), fdel);
  }
  hostSel.addEventListener('change', draw);
  draw();
}
