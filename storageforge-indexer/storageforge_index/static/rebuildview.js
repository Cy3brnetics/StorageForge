'use strict';
/* Rebuild tab: the saved configuration of each host, what changed between versions, and the reinstall script.
   Uses download() from deployview.js. */

const RB = { list: null, host: null, versions: [], version: null, against: null, detail: null };
const rbWhen = (t) => fmtTime(t);

async function loadRebuild() {
  const box = $('#rebuildbox');
  try { RB.list = await getJSON('/api/hostconfigs'); }
  catch (err) { box.replaceChildren(text('p', err.message, 'st-failed')); return; }
  if (RB.host) await pickRebuildHost(RB.host, RB.version, RB.against); else renderRebuild();
}
async function pickRebuildHost(host, version, against = null) {
  RB.host = host;
  try {
    RB.versions = (await getJSON(`/api/hostconfigs?host=${encodeURIComponent(host)}`)).versions;
    RB.version = version || RB.versions[0]?.config_id || null;
    RB.against = against && against !== RB.version ? against : null;
    const aq = RB.against ? `?against=${RB.against}` : '';
    RB.detail = RB.version ? await getJSON(`/api/hostconfigs/${RB.version}${aq}`) : null;
  } catch (err) { $('#rebuildbox').replaceChildren(text('p', err.message, 'st-failed')); return; }
  renderRebuild();
}
function rbCounts(v) {
  return [`${v.mounts} mounts`, v.subvolumes ? `${v.subvolumes} subvolumes` : null, v.zfs_pools ? `${v.zfs_pools} ZFS pools` : null,
    `${v.shares} shares`, `${v.users} users`, `${v.links} symlinks`].filter(Boolean).join(' · ');
}
function renderRebuild() {
  const box = $('#rebuildbox');
  if (RB.host) { box.replaceChildren(...rbHostView()); return; }
  const { versions, not_captured: missing } = RB.list;
  if (!versions.length && !missing.length) { box.replaceChildren(text('p', 'No scanned hosts yet.', 'muted')); return; }
  const rows = versions.map((v) => {
    const open = button(v.host, () => pickRebuildHost(v.host), 'link');
    return el('li', { class: 'card' },
      el('div', { class: 'row' }, el('b', {}, open), v.complete ? '' : text('span', 'mount table only', 'pill local-only')),
      el('span', { class: 'muted small' }, rbWhen(v.captured_at)), el('span', { class: 'small' }, rbCounts(v)));
  });
  box.replaceChildren(
    el('div', { class: 'row end' }, versions.length && can('plans.scripts') ? button('Download all (.tar.gz)', () => download('/api/hostconfigs/bundle', 'hostconfigs.tar.gz'), 'btn sm') : ''),
    el('p', { class: 'muted small' }, `Up to ${RB.list.keep} versions are kept per host. Keep a download somewhere other than this machine.`),
    el('ol', { class: 'gitlist' }, ...rows),
    missing.length ? el('p', { class: 'muted small' }, `Nothing saved yet for ${missing.join(', ')}: scan them.`) : '');
}
const RB_KIND = { device: 'drive', network: 'network', derived: 'bind', zfs: 'ZFS', virtual: 'memory', rootfs: 'system disk', system: 'system disk' };
function rbHostView() {
  const d = RB.detail;
  const back = button('← All hosts', () => { RB.host = null; RB.version = null; RB.against = null; RB.detail = null; loadRebuild(); }, 'btn ghost sm');
  if (!d) return [back, text('p', `Nothing saved for ${RB.host} yet. Scan it, and its configuration appears here.`, 'muted')];
  const pick = el('select', { 'aria-label': 'Version', onchange: () => pickRebuildHost(RB.host, Number(pick.value), null) },
    ...RB.versions.map((v) => el('option', { value: String(v.config_id) }, rbWhen(v.captured_at))));
  pick.value = String(RB.version);
  const q = `?host=${encodeURIComponent(RB.host)}&id=${RB.version}`;
  const live = d.mounts.filter((m) => !['system', 'rootfs'].includes(m.kind));
  const pkgsBox = el('div', { class: 'stack' });
  const fmtDiffLine = (label, items) => el('p', { class: 'small' },
    `${label} (${items.length}): ${items.slice(0, 40).join(', ') || 'none'}${items.length > 40 ? '…' : ''}`);
  const loadPkgs = async () => {
    pkgsBox.replaceChildren(text('p', 'Loading captured packages…', 'muted small'));
    try {
      const pk = await getJSON(`/api/hostconfigs/packages?host=${encodeURIComponent(RB.host)}`);
      const list = pk.packages || [];
      const flatpaks = pk.flatpak || [];
      const snaps = pk.snap || [];
      const repos = pk.repos || [];
      const pmMeta = [pk.pm, [pk.distro, pk.version].filter(Boolean).join(' ')].filter(Boolean).join(' · ');
      const others = (RB.list?.versions || []).map((v) => v.host).filter((h) => h !== RB.host);
      const cmpBox = el('div', { class: 'stack' });
      const cmpSel = others.length ? el('select', { 'aria-label': 'Compare packages against host' },
        new Option('Compare against host…', ''), ...others.map((h) => new Option(h, h))) : null;
      if (cmpSel) cmpSel.addEventListener('change', async () => {
        if (!cmpSel.value) { cmpBox.replaceChildren(); return; }
        try {
          const diff = await getJSON(`/api/hostconfigs/packages?host=${encodeURIComponent(RB.host)}&against=${encodeURIComponent(cmpSel.value)}`);
          const parts = [];
          if (!diff.comparable) {
            parts.push(el('p', { class: 'small muted' }, 'Different package families: names cannot be compared.'));
          } else {
            parts.push(fmtDiffLine(`Only on ${diff.a}`, diff.only_a || []), fmtDiffLine(`Only on ${diff.b}`, diff.only_b || []));
          }
          for (const [title, ka, kb] of [['Flatpak', 'flatpak_only_a', 'flatpak_only_b'], ['Snap', 'snap_only_a', 'snap_only_b'], ['Repos', 'repos_only_a', 'repos_only_b']]) {
            const la = diff[ka] || [], lb = diff[kb] || [];
            if (la.length || lb.length) {
              parts.push(fmtDiffLine(`${title} only on ${diff.a}`, la), fmtDiffLine(`${title} only on ${diff.b}`, lb));
            }
          }
          cmpBox.replaceChildren(...parts);
        } catch (err) { cmpBox.replaceChildren(text('p', err.message, 'st-failed small')); }
      });
      const pkgItems = [
        el('div', { class: 'row wrap' },
          el('span', { class: 'small' }, `${list.length} explicitly installed package${list.length === 1 ? '' : 's'}${pmMeta ? ` (${pmMeta})` : ''}`),
          cmpSel),
        cmpBox,
        list.length ? el('pre', { class: 'small mono' }, list.slice(0, 200).join('\n') + (list.length > 200 ? `\n… ${list.length - 200} more` : '')) : text('p', 'No packages recorded.', 'muted small'),
      ];
      if (flatpaks.length) {
        pkgItems.push(text('h4', `Flatpak (${flatpaks.length})`),
          el('ul', { class: 'copies small mono' }, ...flatpaks.map((x) => el('li', {}, `${x.id}${x.origin ? ` (${x.origin})` : ''}`))));
      }
      if (snaps.length) {
        pkgItems.push(text('h4', `Snap (${snaps.length})`),
          el('ul', { class: 'copies small mono' }, ...snaps.map((x) => el('li', {}, `${x.name}${x.confinement ? ` (${x.confinement})` : ''}`))));
      }
      if (repos.length) {
        pkgItems.push(text('h4', `Repos (${repos.length})`),
          el('ul', { class: 'copies small mono' }, ...repos.map((r) => el('li', {}, [r.where || r.name || r.id, r.url].filter(Boolean).join(' · ')))));
      }
      pkgsBox.replaceChildren(...pkgItems);
    } catch (err) { pkgsBox.replaceChildren(text('p', err.message, 'st-failed small')); }
  };
  const canScripts = can('plans.scripts');
  const out = [
    el('div', { class: 'row' }, back, el('b', {}, d.host)),
    el('div', { class: 'row wrap' }, el('label', { class: 'field' }, text('span', 'Version'), pick),
      canScripts ? button('Reinstall script', () => download(`/api/hostconfigs/script${q}`, 'reinstall.sh'), 'btn pri sm') : '',
      canScripts ? button('Packages script', () => download(`/api/hostconfigs/packages/script?host=${encodeURIComponent(RB.host)}`, 'packages.sh'), 'btn sm') : '',
      button('View packages', loadPkgs, 'btn ghost sm'),
      canScripts ? button('Bundle (.tar.gz)', () => download(`/api/hostconfigs/bundle${q}`, 'hostconfig.tar.gz'), 'btn sm') : ''),
    pkgsBox,
    el('p', { class: 'muted small' }, 'After reinstalling: bash reinstall.sh reports what is missing, and sudo bash reinstall.sh --apply mounts it all. Passwords and keys are not saved, so the script tells you what to set.'),
    el('p', { class: 'small' }, rbCounts(d.summary)),
  ];
  if (!d.summary.complete) out.push(text('p', 'This version comes from a scan that did not read config files. Scan the host again to save its fstab and accounts.', 'st-warn'));
  if (d.unreadable.length) out.push(text('p', `The scan user could not read ${d.unreadable.join(', ')}, so these are not saved. Give it read access, or keep them yourself.`, 'st-warn'));
  out.push(text('h3', `Mounts (${live.length})`));
  out.push(el('ol', { class: 'gitlist' }, ...d.mounts.map((m) => el('li', { class: 'card' },
    el('div', { class: 'row' }, el('b', { class: 'mono small' }, m.target), text('span', RB_KIND[m.kind] || m.kind, 'pill unknown'),
      m.origin === 'live' ? text('span', 'not in fstab', 'pill local-only') : '', m.blocked ? text('span', 'needs credentials', 'pill broken') : ''),
    el('span', { class: 'muted small mono' }, `${m.spec}  ${m.fstype}  ${m.options}`)))));
  if ((d.crypt || []).length) {
    out.push(text('h3', `Encrypted volumes / LUKS (${d.crypt.length})`));
    out.push(el('ul', { class: 'copies small mono' }, ...d.crypt.map((x) => el('li', {},
      `${x.name || '?'}  ${x.spec || ''}${x.key ? `  key:${x.key}` : ''}${x.in_crypttab === false ? '  (not in crypttab)' : ''}`))));
  }
  if (d.datasets.length) {
    out.push(text('h3', `ZFS datasets (${d.datasets.length})`));
    out.push(el('ul', { class: 'copies small mono' }, ...d.datasets.map((x) => el('li', {}, `${x.target}  ${x.name}`))));
  }
  if (d.exports.length) {
    out.push(text('h3', `Shares (${d.exports.length})`));
    out.push(el('ul', { class: 'copies small mono' }, ...d.exports.map((x) => el('li', {}, `${x.protocol}  ${x.path}  ${x.clients || ''}`))));
  }
  if (d.links.length) {
    out.push(text('h3', `Symlinks (${d.links.length})`));
    out.push(el('ul', { class: 'copies small mono' }, ...d.links.map((x) => el('li', {}, `${x.path} → ${x.target}`))));
  }
  const users = d.accounts.users || [];
  if (users.length) {
    out.push(text('h3', `Accounts (${users.length})`));
    out.push(el('ul', { class: 'copies small mono' }, ...users.map((u) => el('li', {}, `${u.name}  ${u.uid}:${u.gid}  ${u.home}`))));
  }
  out.push(text('h3', 'Config files'));
  out.push(d.files.length ? el('ul', { class: 'copies small mono' }, ...d.files.map((f) => el('li', {}, f))) : text('p', 'None saved.', 'muted'));
  out.push(text('h3', 'Changed in this version'));
  const otherVers = RB.versions.filter((v) => v.config_id !== RB.version);
  if (otherVers.length) {
    const cmpVer = el('select', { 'aria-label': 'Compare with version', onchange: () => pickRebuildHost(RB.host, RB.version, cmpVer.value ? Number(cmpVer.value) : null) },
      new Option('Previous version', ''),
      ...otherVers.map((v) => el('option', { value: String(v.config_id) }, rbWhen(v.captured_at))));
    cmpVer.value = RB.against ? String(RB.against) : '';
    out.push(el('div', { class: 'row' }, el('label', { class: 'field' }, text('span', 'Compare with'), cmpVer)));
  }
  if (!d.previous) out.push(text('p', 'This is the first saved version.', 'muted'));
  else if (!d.changes.length) out.push(text('p', 'Nothing in the compared parts.', 'muted'));
  else for (const c of d.changes) {
    out.push(el('b', { class: 'small' }, c.name));
    out.push(text('pre', c.lines.join('\n') + (c.more ? `\n… ${c.more} more lines` : ''), 'small'));
  }
  return out;
}
