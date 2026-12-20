/* A host's pre-update snapshots (preupdate.py): which backend its root filesystem calls for, the policy, the Health line (the newest
   snapshot and whether its way back was verified or tested), every snapshot taken, and the steps to roll back to one. Setting it up, taking
   one now, verifying one and taking the hooks off are deploys of kind preupdate: a dry run first, then apply, on the Deploy page. Nothing here
   rolls a host back: the restore steps are for a person to run. The host menu of the topology opens it. Every string from the server is set as
   text. Loaded after kernel.js. */
const SF_PU_BACKEND = { zfs: 'ZFS snapshot of the root dataset', snapper: 'snapper pre/post pair (btrfs)', btrfs: 'read-only btrfs snapshot',
  lvm: 'LVM snapshot of the root volume', rsync: 'file-level copy with hard links' };

function sfPuWhen(ts) { return ts ? fmtTime(ts) : 'never'; }

async function openPreupdate(host) {
  const base = `/api/hosts/${encodeURIComponent(host)}/preupdate`;
  const id = `sf-dlg-${++sfSeq}`;
  const editor = typeof can === 'function' && can('plans.edit');
  const deployer = typeof can === 'function' && can('deploy.apply');
  const body = sfNode('div', { class: 'sf-preupdate' });
  const close = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Close');
  const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, `Pre-update snapshots of ${host}`),
    sfNode('p', { class: 'muted' }, 'A snapshot of the whole root filesystem right before its packages change: before apt and pacman runs (the Proxmox '
      + 'web UI\'s upgrade too), before System updates and before this application\'s own updates. It is kept for the time set below.'),
    body, sfNode('div', { class: 'sf-actions' }, close));
  const dlg = sfModal(form, id);
  form.addEventListener('submit', (ev) => { ev.preventDefault(); dlg.close(); });
  const deployNow = (mode, title, extra = {}) => { dlg.close(); startDeploy('preupdate', host, mode, title, extra); };

  async function editPolicy(got) {
    const p = got.policy;
    const f = await formDialog({
      title: `Pre-update snapshots of ${host}`,
      body: 'Saved here, and put on the host by the next deploy (a dry run first, then apply).',
      fields: [
        { name: 'enabled', label: 'Take snapshots before updates', type: 'checkbox', value: p.enabled },
        { name: 'backend', label: 'Backend (auto, zfs, snapper, btrfs, lvm or rsync)', value: p.backend, required: true,
          validate: (v) => (['auto', 'zfs', 'snapper', 'btrfs', 'lvm', 'rsync'].includes(v) ? '' : 'auto, zfs, snapper, btrfs, lvm or rsync') },
        { name: 'keep_last', label: 'Keep the newest', value: String(p.keep_last), inputmode: 'numeric', validate: (v) => (/^\d+$/.test(v) ? '' : 'a number') },
        { name: 'max_age_days', label: 'And none older than (days)', value: String(p.max_age_days), inputmode: 'numeric', validate: (v) => (/^\d+$/.test(v) ? '' : 'a number') },
        { name: 'min_free_pct', label: 'Skip, and warn, when less than this % would be free', value: String(p.min_free_pct), inputmode: 'numeric', validate: (v) => (/^\d+$/.test(v) ? '' : 'a number') },
        { name: 'copy_dest', label: 'Folder for a file-level copy (rsync only)', value: p.copy_dest, placeholder: '/mnt/backup/system',
          hint: 'Best on another disk than the root. It must keep owners and hard links: not FAT, exFAT or SMB.' },
        { name: 'excludes', label: 'Also leave out of a copy (one path per line)', multiline: true, value: (p.excludes || []).join('\n') },
        { name: 'quiesce', label: 'Stop these services while a copy is taken (one per line)', multiline: true, value: (p.quiesce || []).join('\n'),
          placeholder: 'postgresql.service' },
        { name: 'block', label: 'Stop the update when no snapshot can be taken', type: 'checkbox', value: p.block },
        { name: 'deadline_min', label: 'Give up on a snapshot after (minutes)', value: String(p.deadline_min), inputmode: 'numeric',
          hint: 'The package manager waits while it is taken. When this runs out it is stopped, what it left is removed and stopped services start again. '
            + 'That cleanup comes after it, so the wait can run up to about 3 minutes longer, and 2 more for each stopped service.',
          validate: (v) => (/^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 600 ? '' : '1 to 600') },
        { name: 'replace_hooks', label: 'Replace the other pre-update hooks on this host (they are disabled, and Remove puts them back)', type: 'checkbox', value: p.replace_hooks },
        { name: 'hook_apt', label: 'Before apt runs (and the Proxmox web UI\'s upgrade)', type: 'checkbox', value: (p.hooks || []).includes('apt') },
        { name: 'hook_pacman', label: 'Before pacman runs', type: 'checkbox', value: (p.hooks || []).includes('pacman') },
        { name: 'hook_updater', label: 'Before this app\'s own updater installs a release, when it runs on this host', type: 'checkbox', value: (p.hooks || []).includes('updater') },
        { name: 'sudo_user', label: 'The account the updater runs as on this host', value: p.sudo_user, placeholder: 'the installation\'s account' },
      ],
      confirm: 'Save' });
    if (!f) return;
    const lines = (v) => v.split('\n').map((x) => x.trim()).filter(Boolean);
    await api(base, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
      enabled: f.enabled, backend: f.backend, keep_last: Number(f.keep_last), max_age_days: Number(f.max_age_days), min_free_pct: Number(f.min_free_pct),
      copy_dest: f.copy_dest, excludes: lines(f.excludes), quiesce: lines(f.quiesce), block: f.block, deadline_min: Number(f.deadline_min), replace_hooks: f.replace_hooks,
      hooks: ['apt', 'pacman', 'updater'].filter((h) => f[`hook_${h}`]), sudo_user: f.sudo_user }) });
    notify('Saved. Deploy it to put it on the host.', 'info');
  }

  async function showSteps(r) {
    let got;
    try { got = await getJSON(`${base}/${encodeURIComponent(r.id)}/restore`); } catch (err) { notify(err.message, 'error'); return; }
    const sid = `sf-dlg-${++sfSeq}`;
    const ok = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Close');
    const tested = typeof can === 'function' && can('deploy.destructive') ? sfNode('button', { type: 'button', class: 'sf-btn', onclick: async () => {
      const f = await formDialog({ title: `Mark the restore of ${r.id} as tested?`, body: 'Say so only after a rollback to it worked: in a drill, on a copy, or for real.',
        fields: [{ name: 'note', label: 'What was done', required: true, placeholder: 'rolled back on a test clone, booted, guests started' }], confirm: 'Mark tested' });
      if (!f) return;
      try { await postJSON(`${base}/${encodeURIComponent(r.id)}/tested`, { note: f.note }); notify('Marked as tested', 'info'); d2.close(); await draw(); } catch (err) { notify(err.message, 'error'); }
    } }, 'Mark restore as tested…') : null;
    const f2 = sfNode('form', { method: 'dialog' }, sfNode('h2', { id: sid }, `Roll ${host} back to ${r.id}`),
      sfNode('p', { class: got.atomic ? 'muted' : 'sf-err' }, got.atomic
        ? `${SF_PU_BACKEND[got.backend] || got.backend}. Nothing here runs by itself: these are the steps, for a person at a console.`
        : 'A file-level copy, which is not atomic: files that changed while it was copied may be caught half way. This is the weakest way back.'),
      sfNode('ol', {}, got.steps.map((s) => sfNode('li', {}, sfNode('b', {}, s.title), sfNode('p', { class: 'muted' }, s.text),
        s.commands.length ? sfNode('pre', { class: 'mono' }, s.commands.join('\n')) : null))),
      sfNode('div', { class: 'sf-actions' }, tested, ok));
    const d2 = sfModal(f2, sid);
    f2.addEventListener('submit', (ev) => { ev.preventDefault(); d2.close(); });
  }

  async function draw() {
    let got;
    try { got = await getJSON(base); } catch (err) { body.replaceChildren(sfNode('p', { class: 'sf-err' }, err.message)); return; }
    const d = got.detected, h = got.health;
    const newest = h.newest;
    const healthLine = newest
      ? `Newest snapshot ${sfPuWhen(newest.created_at)}${newest.release ? `, before ${newest.release}` : ''}. Restore ${
        h.tested_at ? `tested by a person ${sfPuWhen(h.tested_at)}` : newest.verify_status === 'ok' ? `verified ${sfPuWhen(newest.verified_at)} (read back, not booted)`
          : newest.verify_status === 'failed' ? 'verify FAILED' : 'never verified or tested'}. ${h.kept} kept.`
      : 'No pre-update snapshot yet.';
    const rows = got.records.map((r) => sfNode('tr', {},
      sfNode('td', {}, sfPuWhen(r.created_at)), sfNode('td', {}, r.trigger), sfNode('td', {}, r.removed_at ? `removed ${sfPuWhen(r.removed_at)}` : r.status),
      sfNode('td', { class: 'small' }, r.release ? `before ${r.release}` : r.packages.length ? `${r.packages.length} package(s): ${r.packages.slice(0, 6).join(', ')}${r.packages.length > 6 ? '…' : ''}` : r.command || ''),
      sfNode('td', { class: 'small' }, r.status === 'ok' ? (r.restore_tested_at ? 'tested' : r.verify_status === 'ok' ? 'verified' : r.verify_status === 'failed' ? 'verify failed' : '—') : r.reason),
      sfNode('td', {}, r.status === 'ok' && !r.removed_at ? sfNode('button', { type: 'button', class: 'sf-btn ghost', onclick: () => showSteps(r) }, 'Restore steps…') : null)));
    const canDeploy = deployer && got.ready && !got.problems.length;
    body.replaceChildren(
      sfNode('p', {}, sfNode('b', {}, 'Health: '), healthLine),
      sfNode('p', {}, d.backend ? `Root: ${d.fstype} on ${d.source}. Backend: ${SF_PU_BACKEND[got.backend] || got.backend}${got.policy.backend === 'auto' ? ' (picked by the scan)' : ''}.`
        : `Root: ${d.fstype || 'unknown'} on ${d.source || 'unknown'}. ${d.why || ''}`),
      d.backend && !got.atomic ? sfNode('p', { class: 'sf-err' }, 'A file-level copy is not atomic: a file that changes while it is copied can be caught half way. Stop busy services for it (quiesce) where you can.') : null,
      (d.notes || []).map((n) => sfNode('p', { class: 'muted' }, n)),
      got.problems.map((t) => sfNode('p', { class: 'sf-err' }, t)),
      (got.warnings || []).map((t) => sfNode('p', { class: 'sf-err' }, t)),
      got.blocked.map((t) => sfNode('p', { class: 'sf-err' }, t)),
      sfNode('p', { class: 'muted' }, `On the host: ${h.installed ? `installed, hooks: ${h.hooks.join(', ') || 'none seen'}` : 'not set up'}${got.policy.saved ? '' : ' · policy: the defaults'}. `
        + `Keeps the newest ${got.policy.keep_last}, none older than ${got.policy.max_age_days} days, skips when less than ${got.policy.min_free_pct}% would be free`
        + `${got.policy.block ? ', and stops the update then' : ''}; gives up after ${got.policy.deadline_min} minutes, then cleans up (a few minutes more at most).`),
      !got.ready ? sfNode('p', { class: 'muted' }, 'Set up deploy access to this host first.') : null,
      got.records.length ? sfNode('table', { class: 'sf-table' }, sfNode('thead', {}, sfNode('tr', {}, ['When', 'Before', 'State', 'What changed', 'Restore', ''].map((x) => sfNode('th', {}, x)))),
        sfNode('tbody', {}, rows)) : null,
      sfNode('div', { class: 'sf-actions' },
        editor ? sfNode('button', { type: 'button', class: 'sf-btn', onclick: async () => { try { await editPolicy(got); } catch (err) { notify(err.message, 'error'); } await draw(); } }, 'Policy…') : null,
        canDeploy ? sfNode('button', { type: 'button', class: 'sf-btn pri', onclick: () => deployNow('report', `pre-update snapshots on ${host}`) }, 'Deploy (dry run first)…') : null,
        canDeploy && h.installed ? sfNode('button', { type: 'button', class: 'sf-btn', onclick: async () => {
          if (await confirmDialog({ title: `Take a snapshot of ${host} now?`, body: 'Retention may remove the oldest one.', confirm: 'Take snapshot' })) deployNow('apply', `pre-update snapshot of ${host} now`, { run: true });
        } }, 'Snapshot now') : null,
        canDeploy && newest ? sfNode('button', { type: 'button', class: 'sf-btn', onclick: () => deployNow('apply', `verify the newest pre-update snapshot of ${host}`, { verify: true }) }, 'Verify newest') : null,
        deployer && got.ready && h.installed ? sfNode('button', { type: 'button', class: 'sf-btn danger', onclick: async () => {
          if (await confirmDialog({ title: `Take the pre-update hooks off ${host}?`, body: 'The snapshots taken so far stay on the host, and so does their record here.', confirm: 'Remove hooks', danger: true })) deployNow('report', `remove pre-update snapshots from ${host}`, { remove: true });
        } }, 'Remove…') : null));
  }
  await draw();
}
