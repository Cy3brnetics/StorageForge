'use strict';
/* Deploy tab: hosts set up for signed deploys, deployed rsync/rsnapshot jobs (state, runs, actions, snapshots), shares,
   drift, alerts and their channels. Every deploy runs the read-only report on each host first; Apply comes after.
   Loaded after dockerview.js; uses the shared helpers. */

const DP = { data: null, group: null, poll: 0, job: null, err: '', setup: null, settingsForm: null, openRuns: new Set(), cancelRequested: false,
  groupBox: null, rest: null, dismissed: new Set(), starting: false, pollTick: 0, jobPoll: 0, jobFastUntil: 0, historyOffset: 0, autoRefreshAt: 0 };
const JOB_STATE = { ok: 'protected', failed: 'broken', stale: 'local-only', 'never-ran': 'unknown', paused: 'unknown', unseen: 'unknown', missing: 'broken', running: 'local-only' };
const RUN_LINE = /^\s{2}(ok|missing|conflict|->|other)\s/;

const when = (ts) => fmtAgo(ts);
const stamp = (ts) => fmtTime(ts);

async function loadDeploy() {
  const fresh = latest('deploy');
  try {
    const data = await getJSON('/api/deploy');
    if (!fresh()) return;
    DP.data = data;
    DP.err = '';
    if (DEPLOY_SUB === 'jobs') {
      if (sfFeatureOn('backups')) {        // backup jobs found on hosts; nothing of them while the feature is turned off
        getJSON('/api/deploy/snapjobs').then((r) => { DP.found = r.found; renderSnapFound(); }).catch(() => {});
        getJSON('/api/deploy/backupjobs').then((r) => { DP.bfound = r.found; renderSnapFound(); }).catch(() => {});
      }
    }
    // If no deploy panel is open, resume watching any active deploy from recent groups
    if (!DP.group && DP.data?.groups) {
      const active = DP.data.groups.find((g) => ['running', 'queued'].includes(g.state) && !DP.dismissed.has(g.group_id));
      if (active) {
        DP.group = { gid: active.group_id, kind: active.kind, ref: active.ref, mode: active.mode, title: active.title, extra: active.options, runs: [], done: false };
        pollGroup();
      }
    }
  } catch (err) {
    if (!fresh()) return;
    DP.err = err.message;
  }
  renderDeploy();
}

/* ── running a deploy: report first, then apply ─────────────────── */
async function startDeploy(kind, ref, mode, title, extra = {}) {
  if (DP.starting) return;           // one click starts one deploy, however long the answer takes
  DP.starting = true;
  const before = DP.group;
  DP.cancelRequested = false;
  // on screen at once, in place of the button that was pressed; it also keeps loadDeploy from adopting this deploy as a stranger
  DP.group = { kind, ref, mode, title, extra, runs: [], done: false, starting: true };
  if (DEPLOY_SUB === 'schedule') window.DEPLOY_LINK_SUB = 'deploy';
  showTab('deploy');
  deployBoxes();
  renderGroup();
  DP.groupBox.closest('.tab').scrollTop = 0;   // the deploy shows at the top of a tab that may be scrolled to its button
  try {
    const r = await (await postJSON('/api/deploy/start', { kind, ref, mode, ...extra })).json();
    DP.group = { gid: r.group, kind, ref, mode, title, extra, runs: [], done: false };
  } catch (err) {
    if (/not confirmed/.test(err.message)) {   // the password or host key prompt was cancelled: nothing changed, so neither does the panel
      DP.group = before;
      notify(err.message, 'error');
    } else {
      const body = err.body || {};
      DP.group = {
        kind, ref, mode, title, extra,
        error: err.message,
        stale: Boolean(body.stale),
        missingHosts: body.hosts || null,
        blockers: body.blockers || null,
        runs: [], done: true
      };
    }
  } finally { DP.starting = false; }
  renderGroup();
  if (DP.group?.gid) pollGroup();
}

async function cancelGroup(gid, force = false) {
  try {
    DP.cancelRequested = gid;      // the group it was asked for, so another deploy on screen is not shown as stopping
    renderGroup();
    const r = await (await postJSON(`/api/deploy/groups/${gid}/cancel`, { force })).json();
    toast(force ? 'Deploy force stopped' : 'Cancel requested; stopping remaining hosts');
    pollGroup();
  } catch (err) { DP.cancelRequested = false; renderGroup(); notify(err.message, 'error'); }
}

async function retryGroup(gid) {
  toast('Retrying deploy…');
  try {
    const r = await (await postJSON(`/api/deploy/groups/${gid}/retry`, {})).json();
    DP.cancelRequested = false;
    DP.group = { gid: r.group, kind: r.kind, ref: r.ref, mode: r.mode, title: r.title, extra: r.extra, runs: [], done: false };
    renderGroup();
    pollGroup();
  } catch (err) { notify(err.message, 'error'); }
}

async function openGroup(gid, title, kind, ref, mode, extra = {}) {
  try {
    const data = await getJSON(`/api/deploy/groups/${gid}`);
    const g = data.group || {};
    DP.group = { gid, title: title || g.title, kind: kind || g.kind, ref: ref || g.ref, mode: mode || g.mode, extra: extra || g.options || {}, runs: data.runs || [], done: g.state !== 'running' };
    DP.dismissed.delete(gid);
    renderGroup();
    if (!DP.group.done) pollGroup();
    $('#dpgroup')?.scrollIntoView({ block: 'start', behavior: 'smooth' });
  } catch (err) { notify(err.message, 'error'); }
}

async function pollGroup() {
  clearTimeout(DP.poll);
  const g = DP.group;
  if (!g || !g.gid || g.done) return;
  const tick = ++DP.pollTick;                // a newer poll, or another deploy on screen, makes this answer old news
  const current = () => tick === DP.pollTick && g === DP.group;
  try {
    const data = await getJSON(`/api/deploy/groups/${g.gid}`);
    g.fails = 0;
    g.runs = data.runs || [];
    const grp = data.group;
    if (grp) g.state = grp.state;
    g.done = g.runs.length > 0 && (
      ['ok', 'failed', 'incomplete', 'cancelled', 'interrupted'].includes(grp?.state) ||
      g.runs.every((r) => !['running', 'queued'].includes(r.status))
    );
  } catch (err) {
    g.fails = (g.fails || 0) + 1;
    if (g.fails < 5) {                       // the deploy goes on without this page: one lost answer must not end the view of it
      if (current()) DP.poll = setTimeout(pollGroup, 2000);
      return;
    }
    g.error = err.message; g.done = true;
  }
  if (!current()) return;
  renderGroup();
  if (!g.done) DP.poll = setTimeout(pollGroup, 1000);
  else if (g.kind === 'updates' && g.mode === 'report') loadDeploy();     // the System updates list shows what the check found
  else if (g.mode === 'apply') {
    loadDeploy();
    if (g.error) return;
    if (g.kind === 'changes') chApplied(g.ref);
    if (g.kind === 'shares' && typeof loadDesigns === 'function') loadDesigns();     // it refreshes the shares manager too
    if (g.kind === 'jobs') loadMoves(!MV.dirty && MV.plan?.id === g.ref ? g.ref : undefined);
    setTimeout(followJobs, 1000);    // the group's rescans are queued as it ends; the graph and designs reload after them
  }
}

function fillOutput(pre, out) {
  pre.replaceChildren(...(out || '').replace(/\n$/, '').split('\n').map((line) => {
    const m = line.match(RUN_LINE);
    return m ? text('span', line + '\n', `dl-${{ ok: 'ok', missing: 'miss', conflict: 'crit', '->': 'do', other: 'note' }[m[1]]}`) : line + '\n';
  }));
}
function outputBlock(out) {
  const pre = el('pre', { class: 'dpout' });
  fillOutput(pre, out);
  return pre;
}
function redraw(node, sig, build) {          // only when something shown changed: a button rebuilt under the pointer loses its click
  if (node._sig === sig) return;
  node._sig = sig;
  node.replaceChildren(...build().filter(Boolean));
}

/* A run's card lives as long as the deploy is on screen and polls only update it, so what is open, scrolled or selected stays. */
function runCard(r, g, cards) {
  let c = cards.get(r.run_id);
  if (!c) {
    const node = el('details', { class: 'card', id: `dp-run-${r.run_id}`, open: DP.openRuns.has(r.run_id) || !g.done || r.status !== 'ok' || g.runs.length === 1 });
    node.addEventListener('toggle', () => {
      if (node.open) DP.openRuns.add(r.run_id);
      else DP.openRuns.delete(r.run_id);
    });
    c = { node, head: el('summary'), fetched: el('div'), out: outputBlock(''), text: null };
    node.append(c.head, c.fetched, c.out);
    cards.set(r.run_id, c);
  }
  const label = { ok: 'protected', failed: 'broken', refused: 'broken', incomplete: 'local-only', running: 'local-only', queued: 'unknown', skipped: 'unknown', cancelled: 'unknown' }[r.status] || 'unknown';
  redraw(c.head, JSON.stringify([r.host, r.kind, r.mode, r.status, r.summary, r.confirmed_at, r.host_exit]), () => {
    const parts = [el('b', { class: 'mono' }, r.host), ` · ${r.kind}${r.mode === 'apply' ? '' : ' report'} · `, text('span', r.status, `pill ${label}`)];
    if (r.summary) {
      const sm = r.summary;
      const bits = [sm.ok ? `${sm.ok} ok` : '', sm.missing ? `${sm.missing} missing` : '', sm.conflict ? `${sm.conflict} conflict` : '', sm.did ? `${sm.did} did` : ''].filter(Boolean);
      if (bits.length) parts.push(' · ', text('span', bits.join(', '), 'muted small'));
    }
    if (r.confirmed_at) {
      const confPill = r.host_exit === 0 ? text('span', 'confirmed by scan', 'pill protected small') : text('span', `scan: exit ${r.host_exit}`, 'pill broken small');
      confPill.title = `Host finished with exit ${r.host_exit} (confirmed ${stamp(r.confirmed_at)})`;
      parts.push(' · ', confPill);
    }
    return parts;
  });
  redraw(c.fetched, String(r.fetched_log?.fetched_at || ''), () => (r.fetched_log?.output ? [el('details', { class: 'card stack', open: true },
    el('summary', {}, text('b', 'Host log fetched by scan', 'muted small'), text('span', `fetched ${when(r.fetched_log.fetched_at)}`, 'muted small')),
    outputBlock(r.fetched_log.output))] : []));
  const shown = r.output || (r.status === 'queued' ? 'waiting for the hosts before it' : r.status === 'running' ? 'connecting…' : '');
  if (c.text !== shown) {
    const pre = c.out, follow = pre.scrollHeight - pre.scrollTop <= pre.clientHeight + 40;
    c.text = shown;
    fillOutput(pre, shown);
    if (follow) pre.scrollTop = pre.scrollHeight;
  }
  return c.node;
}

function renderGroup() {
  const box = DP.groupBox;
  const g = DP.group;
  if (!box) return;
  if (!g) { box.replaceChildren(); box.hidden = true; box._key = null; return; }
  box.hidden = false;
  const key = g.gid || g;
  if (box._key !== key) {
    box._key = key;
    box._parts = { head: el('div', { class: 'stack' }), runs: el('div', { class: 'stack' }), foot: el('div', { class: 'stack' }), cards: new Map() };
    box.replaceChildren(box._parts.head, box._parts.runs, box._parts.foot);
  }
  const { head, runs, foot, cards } = box._parts;
  const failed = g.runs.filter((r) => ['failed', 'refused'].includes(r.status));
  const unfinished = g.runs.filter((r) => r.status === 'incomplete');

  // Summary counts across runs
  let totOk = 0, totMiss = 0, totCrit = 0, totDid = 0;
  for (const r of g.runs) {
    if (r.summary) {
      totOk += r.summary.ok || 0;
      totMiss += r.summary.missing || 0;
      totCrit += r.summary.conflict || 0;
      totDid += r.summary.did || 0;
    }
  }
  const totals = [totOk ? `${totOk} ok` : '', totMiss ? `${totMiss} missing` : '', totCrit ? `${totCrit} conflict` : '', totDid ? `${totDid} did` : ''].filter(Boolean).join(' · ');

  const cancelling = Boolean(g.gid) && DP.cancelRequested === g.gid;
  const statusLabel = g.starting ? 'starting…' : g.done ? (g.error ? (g.stale ? 'plan changed' : g.gid ? 'lost contact' : 'could not start') : failed.length ? `${failed.length} host(s) failed` : unfinished.length ? `${unfinished.length} host(s) not finished` : 'finished') : (cancelling ? 'stopping…' : 'running…');
  const statusClass = g.done ? (g.error || failed.length ? 'st-failed' : unfinished.length ? 'st-running' : 'st-ok') : 'st-running';
  const retry = g.done && g.gid && (failed.length || unfinished.length || ['failed', 'incomplete', 'cancelled', 'interrupted'].includes(g.state));

  redraw(head, JSON.stringify([statusLabel, totals, Boolean(retry), cancelling, g.done, g.error, g.starting]), () => {
    const tools = el('span', { class: 'row tools' });
    if (!g.done && g.gid) {
      if (!cancelling) {
        tools.append(button('Cancel', () => cancelGroup(g.gid, false), 'btn ghost sm danger'));
      } else {
        tools.append(button('Force stop', () => cancelGroup(g.gid, true), 'btn sm danger'));
      }
    }
    if (retry) tools.append(button('Retry failed hosts', () => retryGroup(g.gid), 'btn pri sm'));
    if (!g.starting) {
      tools.append(button('Close', () => {
        if (g.gid && !g.done) DP.dismissed.add(g.gid);     // closed while it runs: it stays closed when the tab reloads
        DP.group = null; renderGroup();
      }, 'btn ghost sm'));
    }
    const kids = [el('div', { class: 'row' },
      el('div', { class: 'row wrap' },
        el('b', {}, `${g.mode === 'apply' ? 'Applying' : 'Dry run (report)'}: ${g.title}`),
        text('span', statusLabel, statusClass),
        totals ? text('span', `(${totals})`, 'muted small') : ''),
      tools)];
    if (g.error) {
      kids.push(text('p', g.error, 'st-failed'));
      if (g.stale) {
        kids.push(el('div', { class: 'row wrap' },
          button('Run dry run again', () => startDeploy(g.kind, g.ref, 'report', g.title, g.extra), 'btn pri sm')));
      }
      const missing = g.missingHosts || (g.error.match(/on: (.+)$/) || [])[1]?.split(', ');
      if (missing?.length && (can('access.manage') || can('deploy.setup'))) {
        kids.push(el('div', { class: 'row wrap' }, ...missing.map((h) => button(`Set up ${h}…`, () => setupForm(h), 'btn sm'))));
      }
      if (g.blockers?.length) {
        kids.push(el('ul', { class: 'mvcheck' }, ...g.blockers.map((b) => el('li', { class: 'lv-crit' }, `${b.host}: ${b.text}`))));
      }
    }
    return kids;
  });

  const live = new Set(g.runs.map((r) => r.run_id));
  for (const [id, c] of cards) if (!live.has(id)) { c.node.remove(); cards.delete(id); }
  for (const r of g.runs) {
    const node = runCard(r, g, cards);
    if (!node.parentNode) runs.append(node);
  }

  const skipped = g.runs.some((r) => (r.output || '').includes('destructive, skipped'));
  foot.classList.toggle('dpactions', g.done && !g.error && g.mode === 'report');     // stays in view: the reports above it can be long
  // A failed run with no conflict line never got to report: ssh, the key or the runner failed, not the plan
  const broken = failed.filter((r) => !r.summary?.conflict);
  const noReport = g.runs.length > 0 && broken.length === g.runs.length;     // Apply would fail the same way on every host
  redraw(foot, JSON.stringify([g.done, Boolean(g.error), g.mode, failed.length, broken.map((r) => r.host), unfinished.length, skipped]), () => {
    const kids = [];
    if (g.done && !g.error && g.mode === 'apply') {
      if (skipped) {
        kids.push(text('p', 'Drive tasks were skipped, so this plan has not finished. Deploy it again with "include drive tasks" ticked.', 'st-failed small'));
      } else if (unfinished.length) {
        kids.push(text('p', 'The "missing" lines above were not done. Each says what it needs; do that, then deploy again.', 'st-running small'));
      }
      kids.push(text('p', 'These hosts are being rescanned, so the other tabs catch up once their scans end.', 'muted small'));
    }
    if (g.done && !g.error && g.mode === 'report') {
      // When applying from a dry run, pass the dry run's group ID as report_group so the backend checks for plan staleness
      const again = (extra = {}) => startDeploy(g.kind, g.ref, 'apply', g.title, { ...g.extra, ...extra, report_group: g.gid });
      const row = el('div', { class: 'row end wrap' });
      if (noReport) {
        // no Apply: nothing was checked, and it cannot reach these hosts either
      } else if (g.kind === 'changes') {
        const destr = el('input', { type: 'checkbox' });
        row.append(el('label', { class: 'check' }, destr, 'include drive tasks (partition, format, add device)'));
        row.append(button(failed.length ? 'Apply anyway' : 'Apply', () => again({ destructive: destr.checked }), failed.length ? 'btn danger' : 'btn pri'));
      } else if (g.kind === 'jobs') {
        if (!g.extra.remove) row.append(button('Apply, timers paused', () => again({ paused: true }), 'btn'));
        row.append(button(failed.length ? 'Apply anyway' : g.extra.remove ? 'Remove the jobs' : 'Apply', () => again(), failed.length || g.extra.remove ? 'btn danger' : 'btn pri'));
      } else {
        row.append(button(failed.length ? 'Apply anyway' : 'Apply', () => again(), failed.length ? 'btn danger' : 'btn pri'));
      }
      const conflicted = failed.length - broken.length;
      const why = [
        broken.length ? `${broken.map((r) => r.host).join(', ')} could not run the report, so nothing was checked there. Its output above says why; fix that, then Retry failed hosts.${noReport || conflicted ? '' : ' Apply anyway changes the other hosts and fails on these again.'}` : '',
        conflicted ? `The report found problems (conflict lines). Fix them and run the dry run again${noReport ? '' : ', or apply anyway'}.` : '',
      ].filter(Boolean).join(' ');
      kids.push(text('p', failed.length ? why : 'Nothing was changed. "missing" lines are what Apply would do.', failed.length ? 'st-failed small' : 'muted small'));
      if (row.childElementCount) kids.push(row);
    }
    return kids;
  });
}

/* ── deploy access per host ─────────────────────────────────────── */
function setupForm(host, remove = false) {
  const { form, password } = deployAccessForm(host, remove, loadDeploy, () => { DP.setup = null; });
  DP.setup = form;
  window.DEPLOY_LINK_SUB = 'hosts';
  showTab('deploy');
  $('#dpsetup')?.replaceChildren(form);
  (can('access.manage') ? password : form.querySelector('button')).focus();
}

/* Hosts behind NAT that dial in through the tunnel. The install script holds the node's private key and comes only once. */
function remoteNodesCard() {
  const list = el('div', { class: 'stack' });
  const name = el('input', { type: 'text', class: 'mono', placeholder: 'node name, e.g. cabin-nas', 'aria-label': 'Node name' });
  const endpoint = el('input', { type: 'text', class: 'mono', placeholder: 'forge.example.com:2222', 'aria-label': 'Address nodes dial' });
  const refresh = async () => {
    try {
      const r = await getJSON('/api/remote/nodes');
      if (!endpoint.value) endpoint.value = r.endpoint;
      if (!r.tunnel) { list.replaceChildren(text('p', 'The tunnel is not running. Start the stack with docker-compose.remote.yml as well: see docs/remote-nodes.md.', 'muted small')); return; }
      list.replaceChildren(...r.nodes.map((n) => el('div', { class: 'row wrap' }, text('span', n.state, `pill ${n.state === 'ready' ? 'ok' : n.state === 'expired' ? 'failed' : 'unknown'}`), el('b', {}, n.name),
        text('span', [n.host, n.address, n.expires_at ? `key expires ${when(n.expires_at)}` : ''].filter(Boolean).join(' · '), 'muted small'),
        n.reinstall ? text('span', n.reinstall, 'st-failed small') : '',
        n.online && n.state !== 'ready' || n.state === 'connected' ? button('Adopt', async () => {
          try { const out = await (await postJSON(`/api/remote/nodes/${n.id}/adopt`, {})).json(); toast(out.state === 'scanning' ? 'Scanning it: press Adopt again when the scan is done' : `${n.name}: ${out.state}`); refresh(); } catch (err) { notify(err.message, 'error'); }
        }, 'btn sm') : '',
        button('Revoke…', async () => {
          if (!(await confirmDialog({ title: `Cut off ${n.name} now?`, body: 'It can only come back with a new install script.', confirm: 'Cut off', danger: true }))) return;
          try { await api(`/api/remote/nodes/${n.id}`, { method: 'DELETE' }); refresh(); } catch (err) { notify(err.message, 'error'); }
        }, 'btn ghost sm danger'))));
    } catch (err) { list.replaceChildren(text('p', err.message, 'st-failed small')); }
  };
  refresh();
  return el('details', { class: 'card stack' }, el('summary', {}, 'Remote nodes'),
    text('p', 'For hosts the controller cannot reach: they dial in through the tunnel. Only that port needs to be open to them.', 'muted small'),
    list, el('div', { class: 'row wrap' }, name, endpoint, button('Add node', async () => {
      try {
        const r = await (await postJSON('/api/remote/nodes', { name: name.value.trim(), endpoint: endpoint.value.trim() })).json();
        const a = el('a', { href: URL.createObjectURL(new Blob([r.script], { type: 'text/x-shellscript' })), download: `storageforge-remote-${r.name}.sh` });
        a.click(); URL.revokeObjectURL(a.href);
        toast(`Run the downloaded script as root on ${r.name} with --apply. Its key expires ${when(r.expires_at)}. It holds a private key: delete it afterwards.`);
        name.value = ''; refresh();
      } catch (err) { notify(err.message, 'error'); }
    }, 'btn sm')));
}
async function download(url, fallback, body) {   // body: POST it as JSON (for a download that changes something)
  try {
    const res = await (body ? postJSON(url, body) : api(url));
    const a = document.createElement('a'); a.href = URL.createObjectURL(await res.blob());
    a.download = (res.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/)?.[1] || fallback;
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  } catch (err) { notify(err.message, 'error'); }
}

/* ── system updates ─────────────────────────────────────────────── */
function updatePill(u) {
  if (u.blocked) return text('span', 'cannot update', 'pill unknown');
  if (['running', 'queued'].includes(u.status)) return text('span', u.status, 'pill local-only');
  if (u.status && !['ok', 'incomplete'].includes(u.status)) return text('span', u.status, 'pill broken');
  if (u.pending === null) return text('span', u.status ? 'count unknown' : 'not checked', 'pill unknown');
  return u.pending ? text('span', `${u.pending} update${u.pending === 1 ? '' : 's'}`, 'pill local-only') : text('span', 'up to date', 'pill protected');
}
function preupdatePill(p) {          // the host's newest pre-update snapshot (preupdate.py), and whether the way back to it was proven
  if (!p || !p.installed) return '';
  if (!p.newest) return text('span', 'no pre-update snapshot', 'pill broken');
  const proven = p.tested_at ? 'restore tested' : p.verified ? 'verified' : 'restore untested';
  return el('span', { class: `pill ${p.tested_at || p.verified ? 'protected' : 'unknown'}`, title: 'Open the host\'s Pre-update snapshots for the restore steps' },
    `snapshot ${when(p.newest.created_at)} · ${proven}`);
}
function updatesSection(d) {
  const rows = d.updates || [], able = rows.filter((u) => !u.blocked);
  const running = (d.groups || []).some((g) => g.kind === 'updates' && g.state === 'running');
  const updateAll = button(`Update all ${able.length} host${able.length === 1 ? '' : 's'}`, async () => {
    if (await confirmDialog({ title: `Install all system updates on ${able.length} host${able.length === 1 ? '' : 's'} now?`, body: 'Services whose packages change may restart. Nothing reboots.', confirm: 'Install updates' })) startDeploy('updates', 'all', 'apply', 'system updates on all hosts');
  }, 'btn pri sm');
  const check = button('Check for updates', () => startDeploy('updates', 'all', 'report', 'system updates on all hosts'), 'btn sm');
  updateAll.disabled = check.disabled = running || !able.length;
  return el('section', { class: 'stack' },
    el('div', { class: 'row wrap' }, el('h3', {}, 'System updates'), el('span', { class: 'row tools' }, check, updateAll)),
    text('p', 'Runs each host\'s own package manager, on every host at once. One host failing does not stop the others, local config files are kept, and nothing reboots: hosts that need it are marked here.', 'muted small'),
    rows.length ? el('ul', { class: 'dklist' }, ...rows.map((u) => el('li', {}, el('div', { class: 'row wrap' }, el('b', { class: 'mono' }, u.host), updatePill(u),
      u.reboot ? text('span', 'reboot waiting', 'pill local-only') : '', preupdatePill((d.preupdate || {})[u.host]),
      text('span', u.blocked || [u.manager, u.checked_at ? `checked ${when(u.checked_at)}` : '', u.updated_at ? `updated ${when(u.updated_at)}` : ''].filter(Boolean).join(' · '), 'muted small'),
      el('span', { class: 'row tools' }, u.group ? button('Output', () => openGroup(u.group), 'btn ghost sm') : '',
        u.blocked ? '' : button('Update', async () => {
          if (await confirmDialog({ title: `Install all system updates on ${u.host} now?`, body: 'Services whose packages change may restart. Nothing reboots.', confirm: 'Install updates' })) startDeploy('updates', u.host, 'apply', `system updates on ${u.host}`);
        }, 'btn ghost sm'))))))
      : text('p', 'No hosts are set up for deploys yet: set one up under Deploy access.', 'muted small'));
}

/* ── jobs ───────────────────────────────────────────────────────── */
const jobActiveLive = (j) => Boolean(j.live && !['finished', 'failed'].includes(j.live.state) && Date.now() / 1000 - j.live.at <= 300);
const jobLiveAgeBucket = (j) => (j.live ? Math.floor(Math.max(0, Date.now() / 1000 - (j.live.at || 0)) / 10) : -1);
const jobSig = (j) => JSON.stringify([j.state, j.paused, j.last, j.last_ok, j.verify, j.live, jobActiveLive(j), jobLiveAgeBucket(j)]);

function elapsedText(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60), remS = s % 60;
  if (m < 60) return remS ? `${m}m ${remS}s` : `${m}m`;
  const h = Math.floor(m / 60), remM = m % 60;
  return remM ? `${h}h ${remM}m` : `${h}h`;
}

function cleanRunMessage(rc, msg) {
  let s = String(msg || '').trim();
  if (!s) return '';
  s = s.replace(/\(exit\s+\d+,\s*after writing\s+(\d+)\s+bytes\)/gi, (_, b) => `(after writing ${fmtBytes(Number(b))})`);
  if (rc != null) s = s.replace(new RegExp(`\\s*\\(exit\\s+${Number(rc)}\\)`, 'gi'), '');
  return s;
}

function exitHint(rc, msg) {
  const m = String(msg || '');
  if (rc === 255) {
    if (/connection reset|broken pipe|connection timed out|client_loop/i.test(m)) return 'SSH connection dropped mid-transfer';
    if (/permission denied/i.test(m)) return 'SSH key rejected — re-apply the plan';
    if (/no route to host|connection refused|could not resolve/i.test(m)) return 'Host unreachable over SSH';
    return 'SSH transport error';
  }
  if (rc === 3 && /not mounted/i.test(m)) return 'Destination mount missing';
  if (rc === 6) return 'Insufficient disk or metadata headroom';
  if (rc === 8) return 'No configured route answered';
  if (rc === 75) return 'Destination volume busy';
  return '';
}

function applyJobUpdates(list) {
  if (!DP.data?.jobs || !Array.isArray(list)) return;
  const byId = new Map(list.map((u) => [u.id, u]));
  for (const j of DP.data.jobs) {
    const u = byId.get(j.id);
    if (!u) continue;
    const prevRun = JSON.stringify([j.last, j.verify]);
    Object.assign(j, u);
    const nextRun = JSON.stringify([j.last, j.verify]);
    const elNode = document.querySelector(`.dpjob[data-jid="${CSS.escape(j.id)}"]`);
    if (elNode && elNode._sig !== jobSig(j)) elNode.replaceWith(jobRow(j));
    if (DP.job?.runs && DP.job.job?.id === j.id && prevRun !== nextRun) jobHistory(j);
  }
}

async function refreshJobs() {
  const fresh = latest('deployjobs');
  if (!DP.data?.jobs?.length) return;
  let list;
  try { list = (await getJSON('/api/deploy/jobs')).jobs || []; } catch { return; }
  if (!fresh() || !DP.data?.jobs) return;
  applyJobUpdates(list);
}

async function refreshHostJobs(job = null, { quiet = false } = {}) {
  if (!can('deploy.report')) return;
  if (!quiet) toast(job ? `Checking ${job.id} on ${job.runner}…` : 'Refreshing live job status from hosts…');
  try {
    const r = await (await postJSON('/api/deploy/jobs/refresh', job ? { job: job.id } : {})).json();
    applyJobUpdates(r.jobs || []);
    if (!quiet) {
      const checked = r.checked || [];
      const extra = r.ingested ? ` · ${r.ingested} missed run(s) recovered` : '';
      toast(checked.length ? `Checked ${checked.join(', ')}${extra}` : 'No ready runner hosts to query');
    }
  } catch (err) {
    if (!quiet) notify(err.message, 'error');
  }
}

function scheduleJobPoll() {
  clearTimeout(DP.jobPoll);
  DP.jobPoll = 0;
  if (document.hidden || !DP.data?.jobs?.length) return;
  if (DEPLOY_SUB !== 'jobs') return;
  const tab = $('#tab-deploy'), pane = $('#deploy-pane-deploy');
  if (!tab || tab.hidden || (pane && pane.hidden)) return;
  const fast = Date.now() < DP.jobFastUntil || DP.data.jobs.some(jobActiveLive);
  DP.jobPoll = setTimeout(() => { refreshJobs().finally(scheduleJobPoll); }, fast ? 2000 : 8000);
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) scheduleJobPoll(); });

async function jobAction(j, verb) {
  if (verb === 'cutover' && !(await confirmDialog({ title: `Cut over ${j.name}?`, body: 'The source is renamed to *.migrated-<date> after a clean verify.', confirm: 'Cut over', danger: true }))) return;
  toast(`${verb}: ${j.id}…`);
  try {
    const r = await (await postJSON(`/api/deploy/jobs/${j.id}/${verb}`, {})).json();
    if (r.job) applyJobUpdates([r.job]);
    if (r.group) {
      DP.group = { gid: r.group, kind: 'jobs', ref: j.id, mode: 'apply', title: `${verb} ${j.name}`, extra: {}, runs: [], done: false };
      renderGroup(); pollGroup();
    }
    if (verb === 'snapshots') { DP.job = { job: j, snapshots: r.snapshots || [], output: r.status === 'ok' ? '' : r.output }; renderJobPanel(); return; }
    if (['dryrun', 'log', 'cutover', 'status'].includes(verb) || r.status !== 'ok') { DP.job = { job: j, title: verb, output: r.output }; renderJobPanel(); }
    const asyncVerb = ['run', 'verify', 'check', 'dedupe'].includes(verb);
    toast(r.status === 'ok' ? `${verb}: ${asyncVerb ? 'started' : 'done'}` : `${verb}: ${r.status}`);
    if (asyncVerb && r.status === 'ok') {
      DP.jobFastUntil = Date.now() + 30000;
      await refreshJobs();
      scheduleJobPoll();
      if (verb === 'run' && !j.imported && can('deploy.report')) setTimeout(() => refreshHostJobs(j, { quiet: true }), 3500);
    }
    else if (['pause', 'resume', 'run', 'verify', 'check', 'dedupe'].includes(verb)) await refreshJobs();
  } catch (err) { notify(err.message, 'error'); }
}
async function jobHistory(j) {
  try { const r = await getJSON(`/api/deploy/jobs/${j.id}`); DP.job = { job: j, runs: r.runs }; renderJobPanel(); }
  catch (err) { notify(err.message, 'error'); }
}
// a backup job whose key is released at each run: nothing on its host starts it, so say so wherever it is shown
const RUN_KEY_LINE = 'Key released at each run: the repository key never stays on the host, and the controller starts every backup and check of this job itself, so backups stop while the controller is down or its vault is locked, and start again when it is back.';
function jobMenu(j) {
  const a = (label, verb, extra = {}) => ({ label, run: () => jobAction(j, verb), ...extra });
  if (j.imported) return j.method === 'backup' ? backupImportMenu(j, a) : snapJobMenu(j, a);
  const run = j.key_mode === 'run';
  return [{ heading: j.name }, { label: 'Edit in Moves…', run: () => editJob(j) }, '-',
    a('Run now', 'run'), a(j.method === 'backup' ? 'Dry run (what it would read and delete)' : 'Dry run (what it would copy)', 'dryrun'),
    j.method === 'backup' ? a('Check the repository now', 'check') : j.method !== 'git' ? a('Verify checksums now', 'verify') : null,
    run ? (j.paused ? a('Resume its schedule', 'resume') : a('Pause its schedule', 'pause'))
      : (j.paused ? a('Resume timers', 'resume') : a('Pause timers', 'pause')), '-',
    a('Live status', 'status'), { label: 'History', run: () => jobHistory(j) }, a('Journal log', 'log'),
    j.snapshots ? a('Snapshots…', 'snapshots') : null,
    j.method === 'backup' && j.snapshots && !run && can('plans.edit') ? { label: 'Add a restore test…', run: () => addRestoreTest(j) } : null,
    j.extent_dedup ? a('Run duperemove now', 'dedupe') : null,
    j.method === 'move' && j.local ? a('Cut over (rename the source)', 'cutover', { danger: true }) : null,
    j.took_over && !j.took_over.given_back ? { label: `Give back ${j.took_over.name}…`, run: () => giveBack(j, j.took_over.name) } : null,
    '-', { label: 'Open the plan in Moves', run: () => { showTab('moves'); loadMoves(j.plan_id); } },
    { label: 'Copy job id', run: () => copyText(j.id) }];
}
function renderLiveBlock(j, active) {
  const lv = j.live;
  if (!lv || ['finished', 'failed'].includes(lv.state)) return '';
  const nowSec = Math.floor(Date.now() / 1000);
  const age = Math.max(0, nowSec - (lv.at || 0));
  if (!active) {
    return el('div', { class: 'dp-live stale' },
      el('div', { class: 'row wrap' },
        text('span', `Unconfirmed '${lv.state}' · last heard ${when(lv.at)} (runner has not reported since)`, 'muted small'),
        !j.imported && can('deploy.report') ? button('Check host', () => refreshHostJobs(j), 'btn ghost sm') : ''));
  }
  const summary = [
    lv.state,
    lv.percent != null ? `${lv.percent}%` : '',
    lv.bytes > 0 ? (lv.total_bytes > lv.bytes ? `${fmtBytes(lv.bytes)} / ${fmtBytes(lv.total_bytes)}` : `${fmtBytes(lv.bytes)} written`) : '',
    lv.speed || '',
    lv.started_at ? `elapsed ${elapsedText(Math.max(0, nowSec - lv.started_at))}` : '',
    lv.route ? `via ${lv.route}${lv.node ? ' ' + lv.node : ''}` : '',
    lv.dedup_ratio ? `dedup ${Math.round(lv.dedup_ratio * 100)}%` : '',
  ].filter(Boolean).join(' · ');
  const barFill = el('span', lv.percent != null ? { style: `width:${Math.max(2, Math.min(100, lv.percent))}%` } : {});
  return el('div', { class: 'dp-live' },
    el('div', { class: 'row wrap' },
      text('span', summary, 'small'),
      el('span', { class: 'grow' }),
      !j.imported && can('deploy.report') && age >= 10 ? button('Refresh', () => refreshHostJobs(j), 'btn ghost sm') : ''),
    el('div', { class: `dp-prog${lv.percent == null ? ' indet' : ''}`, role: 'progressbar',
      ...(lv.percent != null ? { 'aria-valuenow': String(lv.percent), 'aria-valuemin': '0', 'aria-valuemax': '100' } : {}) }, barFill),
    lv.detail ? text('span', lv.detail, 'muted small') : '');
}
function renderLastRun(j, last, active) {
  if (!last) return active ? '' : text('span', j.paused ? 'paused' : 'no run reported yet', 'muted small');
  const dur = last.end && last.start && last.end > last.start ? `in ${elapsedText(last.end - last.start)}` : '';
  if (last.rc === 0) {
    const bits = [
      `last run ${when(last.end || last.start)}: ok`,
      dur,
      last.bytes ? fmtBytes(last.bytes) : '',
      last.files ? `${last.files.toLocaleString()} file${last.files === 1 ? '' : 's'}` : '',
      last.message || '',
    ].filter(Boolean);
    return el('span', { class: 'dp-last small', title: last.message || '' }, bits.join(' · '));
  }
  const hint = exitHint(last.rc, last.message);
  const cleaned = cleanRunMessage(last.rc, last.message);
  const headBits = [
    `last run ${when(last.end || last.start)}: exit ${last.rc}`,
    hint ? `(${hint})` : '',
    dur ? `after ${elapsedText(last.end - last.start)}` : '',
  ].filter(Boolean).join(' ');
  return el('div', { class: 'dp-err-box' },
    el('div', { class: 'row wrap' },
      text('span', headBits, 'st-failed small'),
      el('span', { class: 'grow' }),
      el('span', { class: 'row tools' },
        can('deploy.report') ? button('Status', () => jobAction(j, 'status'), 'btn ghost sm') : '',
        can('deploy.report') ? button('Journal log', () => jobAction(j, 'log'), 'btn ghost sm') : '',
        button('History', () => jobHistory(j), 'btn ghost sm'))),
    cleaned ? el('pre', { class: 'dp-err-msg' }, cleaned) : '');
}
function jobRow(j) {
  const last = j.last, verify = j.verify;
  const active = jobActiveLive(j);
  const shownState = active && !j.paused && j.state !== 'missing' ? 'running' : j.state;
  const taken = j.imported && j.taken_over && !j.taken_over.given_back;
  const canOpen = !j.imported || j.method !== 'backup' || (!!j.snapshots && !taken);
  const canRun = !taken && j.runnable !== false;
  const li = el('li', { class: 'dpjob', dataset: { jid: j.id } },
    el('div', { class: 'dp-job-head' }, text('span', shownState, `pill ${JOB_STATE[shownState] || 'unknown'}`), el('b', { class: 'dp-job-name' }, j.name),
      j.key_mode === 'run' ? el('span', { class: 'pill local-only', title: RUN_KEY_LINE }, 'runs only while the controller is up') : '',
      el('span', { class: 'row tools' },
        canRun ? button('Run now', () => jobAction(j, 'run'), 'btn ghost sm') : '',
        canOpen ? button(j.method === 'snapper' ? 'Show config' : 'Dry run', () => jobAction(j, 'dryrun'), 'btn ghost sm') : '',
        canOpen ? button('Edit…', () => editJob(j), 'btn ghost sm') : '',
        button('⋯', (ev) => { const r = ev.currentTarget.getBoundingClientRect(); openMenu(jobMenu(j), r.right, r.bottom + 4, ev.currentTarget); }, 'btn ghost sm'))),
    text('span', [j.method, j.imported ? 'imported' : '', j.schedule ? `on "${j.schedule}"` : j.imported ? 'no schedule found' : 'run on demand',
      j.imported && j.backups && j.backups.length > 1 ? `backs up ${j.backups.map((b) => b.src).join(', ')}` : '',
      j.imported && j.levels ? Object.entries(j.levels).map(([k, v]) => `${k} ${v}`).join(', ') : '', j.fstype ? `on ${j.fstype}` : '', j.window ? `window ${j.window}` : '',
      j.snapshot ? 'btrfs snapshot first' : '', j.pre.length ? `${j.pre.length} pre command(s)` : '', j.verify_schedule ? `verify ${j.verify_schedule}` : '',
      j.transport && j.transport !== 'rsync' ? `${j.transport} stream` : '', j.routes && j.routes.length ? `routes ${j.routes.map((r) => r.via).join(' > ')}` : '',
      j.dedup ? 'dedup' : '', j.extent_dedup ? `duperemove ${j.extent_dedup}` : '',
      `runs on ${j.runner}`].filter(Boolean).join(' · '), 'muted small'),
    j.key_mode === 'run' ? text('span', RUN_KEY_LINE, 'small st-running') : '',
    j.took_over ? text('span', j.took_over.given_back ? `took over ${j.took_over.name}, given back ${when(j.took_over.given_back.at)}: it runs as its host set it up`
      : `took over ${j.took_over.name}: its config is backed up and its cron lines or timer are off. Removing this job does not bring it back: Give back does.`, 'muted small') : '',
    j.taken_over ? text('span', j.taken_over.given_back ? `given back ${when(j.taken_over.given_back.at)}` : `taken over into Moves plan #${j.taken_over.plan}, whose jobs run in its place`, 'muted small') : '',
    renderLiveBlock(j, active),
    renderLastRun(j, last, active),
    j.last_ok && j.last_ok !== last ? text('span', `last good run ${when(j.last_ok.end)}`, 'muted small') : '',
    verify ? text('span', `verify ${when(verify.end)}: ${verify.message}`, verify.rc === 0 ? 'muted small' : 'st-failed small') : '',
    ...(j.fit || []).map(fitLine));
  li._sig = jobSig(j);
  li._menu = () => jobMenu(j);
  return li;
}
function renderJobPanel() {
  const box = $('#dpjobpanel');
  if (!box) return;
  const v = DP.job;
  if (!v) { box.replaceChildren(); box.hidden = true; return; }
  box.hidden = false;
  const kids = [el('div', { class: 'row' }, el('b', {}, v.job.name), button('Close', () => { DP.job = null; renderJobPanel(); }, 'btn ghost sm'))];
  if (v.output) kids.push(text('span', v.title || '', 'muted small'), outputBlock(v.output));
  if (v.runs) {
    kids.push(el('table', { class: 'dptable' }, el('tr', {}, ...['When', 'Kind', 'Result', 'Copied', 'Message'].map((h) => el('th', {}, h))),
      ...v.runs.map((r) => el('tr', {}, el('td', { title: stamp(r.start) }, when(r.end || r.start)), el('td', {}, r.kind + (r.level ? ` ${r.level}` : '')),
        el('td', { class: r.rc === 0 ? '' : 'st-failed' }, r.rc === 0 ? 'ok' : `exit ${r.rc}`),
        el('td', {}, r.bytes ? `${fmtBytes(r.bytes)} · ${r.files.toLocaleString()} files` : ''), el('td', { class: 'small' }, `${r.message || ''}${r.via === 'scan' ? ' (from a scan)' : ''}`)))));
    if (!v.runs.length) kids.push(text('p', 'No runs reported yet.', 'muted'));
  }
  if (v.snapshots) {
    if (!v.snapshots.length) kids.push(text('p', 'No snapshots yet: the first one is taken on the job\'s schedule (or Run now).', 'muted'));
    kids.push(el('ul', { class: 'dklist' }, ...v.snapshots.map((s) => el('li', {},
      button([s.label || s.name, stamp(s.time), s.size ? fmtBytes(s.size) : ''].filter(Boolean).join(' · '), () => browseSnapshot(v.job, s.name, ''), 'link')))));
  }
  if (v.browse) {
    const b = v.browse;
    const up = b.path ? b.path.split('/').slice(0, -1).join('/') : null;
    kids.push(el('div', { class: 'row' }, el('b', { class: 'mono' }, `${b.snapshot}:/${b.path}`),
      up !== null ? button('↑ Up', () => browseSnapshot(v.job, b.snapshot, up), 'btn ghost sm') : '',
      b.path ? button('Restore this folder', () => restoreFrom(v.job, b.snapshot, b.path), 'btn sm') : ''));
    if (b.error) kids.push(text('p', b.error, 'st-failed small'));
    kids.push(el('ul', { class: 'fbrowse' }, ...b.entries.map((e) => {
      const rel = (b.path ? b.path + '/' : '') + e.name;
      return el('li', {}, e.type === 'd' ? button(e.name + '/', () => browseSnapshot(v.job, b.snapshot, rel), 'n mono link') : el('span', { class: 'n mono' }, e.name),
        text('span', e.type === 'd' ? '' : fmtBytes(e.size), 's'), button('Restore', () => restoreFrom(v.job, b.snapshot, rel), 'btn ghost sm'));
    })));
  }
  box.replaceChildren(...kids);
  box.scrollIntoView({ block: 'nearest' });
}
async function browseSnapshot(j, snapshot, path) {
  try {
    const b = await (await postJSON(`/api/deploy/jobs/${j.id}/browse`, { snapshot, path })).json();
    DP.job = { ...DP.job, job: j, browse: b }; renderJobPanel();
  } catch (err) { notify(err.message, 'error'); }
}
async function restoreFrom(j, snapshot, path) {
  if (!(await confirmDialog({ title: `Restore ${path} from ${snapshot}?`, body: `It goes to ${j.source}, beside the original as ${path}.restored-<time>. Nothing is overwritten.`, confirm: 'Restore' }))) return;
  try {   // it runs in the background; its runs show like a deploy's
    const r = await (await postJSON(`/api/deploy/jobs/${j.id}/restore`, { snapshot, path })).json();
    DP.group = { gid: r.group, kind: 'restore', ref: j.id, mode: 'apply', title: `restore ${path} from ${snapshot} into ${j.source}:${r.target}`,
                 extra: {}, runs: [], done: false };
    renderGroup(); pollGroup(); toast('Restore started');
  } catch (err) { notify(err.message, 'error'); }
}

/* ── rsnapshot and snapper jobs StorageForge did not deploy ─────── */
function fitLine(f) { return text('span', f.text, f.level === 'crit' ? 'st-failed small' : 'muted small'); }
function snapJobMenu(j, a) {
  return [{ heading: j.name }, { label: 'Edit…', run: () => editJob(j) }, '-',
    a('Run now', 'run'), a(j.method === 'snapper' ? 'Show config and snapshots' : 'Dry run (what it would copy)', 'dryrun'),
    j.paused ? a('Resume its schedule', 'resume') : a('Pause its schedule', 'pause'), '-', a('Live status', 'status'), { label: 'History', run: () => jobHistory(j) }, a('Log', 'log'), a('Snapshots…', 'snapshots'),
    { label: 'Retention…', run: () => editRetention(j) }, '-',
    { label: 'Forget (leaves the host as it is)', run: () => forgetJob(j), danger: true }, { label: 'Copy job id', run: () => copyText(j.id) }];
}
// a restic, Borg or Kopia backup StorageForge did not deploy: its host's own setup runs it, and only its retention changes in place
function backupImportMenu(j, a) {
  const taken = j.taken_over && !j.taken_over.given_back;
  const canRun = !taken && j.runnable !== false;
  return [{ heading: j.name }, !taken && j.snapshots ? { label: 'Retention…', run: () => editRetention(j) } : null,
    taken ? { label: 'Give back…', run: () => giveBack(j, j.name) } : { label: 'Take over…', run: () => takeOverBackup(j) },
    taken ? { label: `Open Moves plan #${j.taken_over.plan}`, run: () => { showTab('moves'); loadMoves(j.taken_over.plan); } } : null, '-',
    canRun ? a('Run now', 'run') : null, !taken && j.snapshots ? a('Dry run (what it would read and delete)', 'dryrun') : null,
    !taken ? (j.paused ? a('Resume its schedule', 'resume') : a('Pause its schedule', 'pause')) : null, '-', a('Live status', 'status'), { label: 'History', run: () => jobHistory(j) }, a('Log', 'log'),
    j.snapshots ? a('Snapshots…', 'snapshots') : null, '-',
    { label: 'Forget (leaves the host as it is)', run: () => forgetJob(j), danger: true }, { label: 'Copy job id', run: () => copyText(j.id) }];
}
function dpFormDialog({ title, body = '', fields = [], confirm = 'Save', cancel = 'Cancel' }) {
  return new Promise((resolve) => {
    const id = `dp-dlg-${++DP.pollTick}`;
    let answer = null;
    const inputs = fields.map((f) => {
      if (f.type === 'select') {
        const sel = sfNode('select', { name: f.name, required: !!f.required },
          ...(f.options || []).map((opt) => {
            const val = typeof opt === 'string' ? opt : opt.value;
            const lbl = typeof opt === 'string' ? opt : opt.label;
            return sfNode('option', { value: val, selected: val === f.value }, lbl);
          }));
        if (f.value != null) sel.value = f.value;
        return sel;
      }
      return sfNode('input', {
        type: f.type || 'text', name: f.name, value: f.value ?? '', placeholder: f.placeholder,
        required: !!f.required, min: f.min, max: f.max, autocomplete: 'off', spellcheck: false,
      });
    });
    const err = sfNode('p', { class: 'sf-err', role: 'alert', hidden: true });
    const no = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, cancel);
    const form = sfNode('form', { method: 'dialog' },
      sfNode('h2', { id }, title),
      ...String(body).split('\n\n').filter(Boolean).map((t) => sfNode('p', { class: 'muted' }, t)),
      ...fields.map((f, i) => sfNode('label', { class: 'sf-field' }, sfNode('span', {}, f.label), inputs[i], f.hint ? sfNode('small', {}, f.hint) : null)),
      err,
      sfNode('div', { class: 'sf-actions' }, no, sfNode('button', { type: 'submit', class: 'sf-btn pri' }, confirm)));
    const dlg = sfModal(form, id);
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const values = {};
      for (const [i, f] of fields.entries()) {
        const v = inputs[i].value.trim();
        const bad = f.validate ? f.validate(v) : '';
        if (bad) { err.textContent = bad; err.hidden = false; inputs[i].focus(); return; }
        values[f.name] = v;
      }
      answer = values;
      dlg.close();
    });
    no.addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => resolve(answer));
    if (inputs[0]) { inputs[0].focus(); if (typeof inputs[0].select === 'function') inputs[0].select(); }
  });
}
async function addRestoreTest(j) {
  const form = await dpFormDialog({
    title: `Add a restore test for ${j.name}`,
    body: `Stages a change plan with a restore-test step for job ${j.id} on ${j.runner}. Deploy the plan to run or schedule the restore test.`,
    confirm: 'Stage restore test',
    fields: [
      { name: 'scratch', label: 'Scratch folder', required: true, placeholder: '/srv/restore-test',
        hint: 'A dataset of its own, outside the backed-up folder.',
        validate: (v) => (v && v.startsWith('/') ? '' : 'Give the scratch folder, an absolute path such as /srv/restore-test.') },
      { name: 'schedule', label: 'Schedule', type: 'select', value: 'none',
        options: [{ value: 'none', label: 'none (run once)' }, { value: 'daily', label: 'daily' }, { value: 'weekly', label: 'weekly' }] },
      { name: 'sample', label: 'Sample size (files)', type: 'number', value: '200', min: '1', max: '10000', placeholder: '200' },
      { name: 'name', label: 'Restore test name', value: j.id, placeholder: j.id },
    ],
  });
  if (form === null) return;
  try {
    const r = await (await postJSON(`/api/deploy/jobs/${j.id}/restore-test`, {
      scratch: form.scratch,
      schedule: form.schedule || 'none',
      sample: form.sample || '200',
      ...(form.name ? { name: form.name } : {}),
    })).json();
    toast(`Change plan #${r.plan_id} staged: deploy it from Changes`);
    showTab('changes');
    if (typeof loadChanges === 'function') loadChanges(r.plan_id);
  } catch (err) { notify(err.message, 'error'); }
}
function snapMapsChanged() {       // the graphs and the Files map hold what they last loaded
  FM.data = null;
  loadGraph(); loadDesigns();
  if (fmActive()) fmLoad();
}
function editJob(j) {
  if (!j.imported) { showTab('moves'); loadMoves(j.plan_id); return; }
  if (j.method === 'snapper' || j.method === 'backup') { editRetention(j); return; }
  editRsnapshotJob(j);
}
function editRsnapshotJob(j) {
  const id = `dp-edit-${++DP.pollTick}`;
  const rootIn = sfNode('input', { type: 'text', class: 'mono', value: j.root || j.dst || '', placeholder: '/mnt/backups/host', spellcheck: false, autocomplete: 'off' });
  const initial = (j.backups && j.backups.length ? j.backups : (j.sources || []).map((s) => ({ src: s, dst: 'localhost/' })))
    .map((b) => ({ src: b.src || '', dst: b.dst || 'localhost/' }));
  if (!initial.length) initial.push({ src: '', dst: 'localhost/' });
  const rowsBox = sfNode('div', { class: 'stack' });
  const rows = [];
  const addRow = (b = { src: '', dst: 'localhost/' }) => {
    const srcIn = sfNode('input', { type: 'text', class: 'mono', value: b.src || '', placeholder: '/home/ or user@host:/path/', 'aria-label': 'Source folder', spellcheck: false, autocomplete: 'off', style: 'flex:2' });
    const dstIn = sfNode('input', { type: 'text', class: 'mono', value: b.dst || '', placeholder: 'localhost/', 'aria-label': 'Folder in snapshot', spellcheck: false, autocomplete: 'off', style: 'flex:1' });
    const rm = sfNode('button', { type: 'button', class: 'btn ghost sm danger', title: 'Remove folder', 'aria-label': 'Remove folder' }, '×');
    const rowEl = sfNode('div', { class: 'row' }, srcIn, dstIn, rm);
    const entry = { srcIn, dstIn, rowEl };
    rm.addEventListener('click', () => {
      if (rows.length <= 1) { srcIn.value = ''; dstIn.value = ''; return; }
      rows.splice(rows.indexOf(entry), 1);
      rowEl.remove();
    });
    rows.push(entry);
    rowsBox.append(rowEl);
  };
  for (const b of initial) addRow(b);
  const addBtn = sfNode('button', { type: 'button', class: 'btn ghost sm' }, '+ Add folder');
  addBtn.addEventListener('click', () => { addRow(); rows[rows.length - 1].srcIn.focus(); });

  const excludesIn = sfNode('textarea', {
    rows: 3, class: 'mono', placeholder: '*.tmp\n.cache/\n/proc', spellcheck: false,
    style: 'width:100%;background:var(--bg);border:1px solid var(--line-2);border-radius:6px;padding:6px 8px;color:var(--fg);font-size:12px;resize:vertical',
  });
  excludesIn.value = (j.excludes || []).join('\n');

  const nowKeep = Object.entries(j.levels || {}).map(([k, v]) => `${k}=${v}`).join(' ');
  const keepIn = sfNode('input', { type: 'text', class: 'mono', value: nowKeep, placeholder: 'daily=7 weekly=4 monthly=3', spellcheck: false, autocomplete: 'off' });
  const err = sfNode('p', { class: 'sf-err', role: 'alert', hidden: true });
  const cancelBtn = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, 'Cancel');
  const movesBtn = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, 'Plan in Moves instead…');
  const saveBtn = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Save');

  const parseKeep = () => {
    const v = keepIn.value.trim();
    if (!/^\w+=\d+(\s+\w+=\d+)*$/.test(v)) return null;
    const keep = {};
    for (const w of v.split(/\s+/)) {
      const [k, n] = w.split('=');
      if (Number(n) < 1) return null;
      keep[k] = Number(n);
    }
    return keep;
  };
  const readBackups = () => rows.map((r) => ({ src: r.srcIn.value.trim(), dst: r.dstIn.value.trim() })).filter((b) => b.src || b.dst);

  const form = sfNode('form', { method: 'dialog' },
    sfNode('h2', { id }, `Edit ${j.name}`),
    sfNode('p', { class: 'muted small' }, `Updates ${j.config || 'the rsnapshot config'} on ${j.runner} (a backup copy is kept at ${j.config}.sf-bak) and runs rsnapshot configtest before saving.`),
    sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Snapshot root'), rootIn),
    sfNode('div', { class: 'sf-field' }, sfNode('span', {}, 'Folders to back up (source and folder inside snapshot)'), rowsBox, sfNode('div', { class: 'row' }, addBtn)),
    sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Excludes (one per line)'), excludesIn),
    sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Keep, per level'), keepIn, sfNode('small', {}, 'A level, an equals sign and a count, with a space between levels (like daily=7 weekly=4).')),
    err,
    sfNode('div', { class: 'sf-actions' }, movesBtn, cancelBtn, saveBtn));
  const dlg = sfModal(form, id);

  cancelBtn.addEventListener('click', () => dlg.close());
  movesBtn.addEventListener('click', async () => {
    if (typeof MV !== 'undefined' && MV.dirty && !(await confirmDialog({ title: 'Replace unsaved move plan?', body: 'Moves holds changes that have not been saved.', confirm: 'Replace', danger: true }))) return;
    const rootVal = (rootIn.value.trim() || j.root || '/').replace(/\/+$/, '') || '/';
    const exList = excludesIn.value.split('\n').map((x) => x.trim()).filter(Boolean);
    const keepParsed = parseKeep() || (j.levels || {});
    const keepOpts = { hourly: 0, daily: 0, weekly: 0, monthly: 0 };
    for (const k of ['hourly', 'daily', 'weekly', 'monthly']) if (keepParsed[k]) keepOpts[k] = keepParsed[k];
    const matchHost = (raw) => {
      const n = raw.toLowerCase();
      const norm = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
      return (MV.hosts || []).find((h) => h.toLowerCase() === n) || (MV.hosts || []).find((h) => norm(h) === norm(raw)) || raw;
    };
    const steps = readBackups().map((b) => {
      const m = b.src.match(/^(?:([^@\s/:]+)@)?([^:\s/]+):(\/.*)$/);
      const srcHost = m ? matchHost(m[2]) : j.runner;
      const srcPath = m ? m[3] : b.src;
      const rel = b.dst.replace(/^\.\/?/, '').replace(/^\/+|\/+$/g, '');
      const dstPath = rel ? `${rootVal === '/' ? '' : rootVal}/${rel}` : rootVal;
      const step = blankStep({ host: srcHost, path: srcPath }, { host: j.runner, path: dstPath });
      step.method = 'rsnapshot';
      step.excludes = [...exList];
      step.options.keep = { ...keepOpts };
      if (m && m[1]) step.options.src_login = `${m[1]}@${m[2]}`;
      return step;
    });
    if (typeof MV !== 'undefined') {
      MV.plan = { name: j.name || 'Imported rsnapshot', steps: steps.length ? steps : [blankStep({ host: j.runner, path: '/' }, { host: j.runner, path: rootVal })] };
      MV.dirty = true;
      MV.result = null;
    }
    dlg.close();
    showTab('moves');
  });

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.hidden = true;
    const root = rootIn.value.trim();
    if (!root.startsWith('/')) { err.textContent = 'Snapshot root must be an absolute path.'; err.hidden = false; rootIn.focus(); return; }
    const backups = readBackups();
    if (!backups.length) { err.textContent = 'Add at least one folder to back up.'; err.hidden = false; rows[0]?.srcIn.focus(); return; }
    for (const b of backups) {
      if (!b.src || !b.dst) { err.textContent = 'Each backup row needs both a source and a folder name inside the snapshot.'; err.hidden = false; return; }
    }
    const keep = parseKeep();
    if (!keep) { err.textContent = 'Write retention as level=count with counts of 1 or more, like daily=7 weekly=4.'; err.hidden = false; keepIn.focus(); return; }
    const excludes = excludesIn.value.split('\n').map((x) => x.trim()).filter(Boolean);
    try {
      const r = await (await postJSON(`/api/deploy/jobs/${j.id}/edit`, { root, backups, excludes, keep }, { busy: saveBtn })).json();
      if (r.status !== 'ok') { err.textContent = r.output || `edit: ${r.status}`; err.hidden = false; return; }
      dlg.close();
      DP.job = { job: j, title: 'edit', output: r.output }; renderJobPanel(); loadDeploy(); snapMapsChanged();
      toast('Backup config updated');
    } catch (e) { err.textContent = e.message; err.hidden = false; }
  });
  rootIn.focus();
}
async function editRetention(j) {
  const now = Object.entries(j.levels || {}).map(([k, v]) => `${k}=${v}`).join(' ');
  const form = await formDialog({
    title: `How many of ${j.name}'s snapshots to keep?`,
    body: j.method === 'backup' ? `A lower count deletes older snapshots at its next prune. Its config is backed up first, and put back if ${j.tool === 'kopia' ? 'Kopia' : 'its tool'} refuses the change.`
      : `A lower count deletes older snapshots at the next ${j.method === 'snapper' ? 'cleanup' : 'rotation'}.`,
    fields: [{ name: 'keep', label: 'Keep, per level', value: now, placeholder: 'daily=7 weekly=4', hint: 'A level, an equals sign and a count, with a space between levels.',
               validate: (v) => (/^\w+=\d+(\s+\w+=\d+)*$/.test(v) ? '' : 'Write it as level=count, like daily=7 weekly=4.') }],
  });
  if (form === null || form.keep === now) return;
  const keep = {};
  for (const w of form.keep.split(/\s+/)) { const [k, v] = w.split('='); keep[k] = Number(v); }
  try {
    const r = await (await postJSON(`/api/deploy/jobs/${j.id}/retention`, { keep })).json();
    DP.job = { job: j, title: 'retention', output: r.output }; renderJobPanel(); loadDeploy();
  } catch (err) { notify(err.message, 'error'); }
}
// Take over: backup steps in a new Moves plan, filled from what was found; its apply backs up the config and turns the old schedule off
async function takeOverBackup(j) {
  const fields = [
    { name: 'key_secret', label: 'Repository key, as a vault secret', placeholder: 'RESTIC-PHOTOS' },
    { name: 'key_file', label: 'or the host\'s own password file', value: j.password_file || '', placeholder: '/etc/restic/password' },
    { name: 'sources', label: 'Folders to back up', value: (j.sources || []).join(', '), placeholder: '/srv/photos, /home', hint: 'Absolute paths, a comma between them.',
      validate: (v) => (v && v.split(',').every((p) => p.trim().startsWith('/')) ? '' : 'Name at least one folder, each an absolute path.') },
  ];
  if ((j.repositories || []).length > 1) {
    fields.push({ name: 'repository', label: 'Repository (when config has several)', type: 'select', value: j.repositories[0] || '', options: j.repositories });
  }
  fields.push({ name: 'credentials', label: 'Cloud backend credentials (optional, NAME=vault-secret)', placeholder: 'AWS_ACCESS_KEY_ID=s3-key, AWS_SECRET_ACCESS_KEY=s3-sec', hint: 'Comma-separated NAME=secret pairs for cloud backends.' });
  const form = await dpFormDialog({
    title: `Take over ${j.name}?`,
    body: `This makes a Moves plan with a backup step for each folder, filled from what was found on ${j.runner}. Nothing changes on the host until you deploy it: then its config is copied to <config>.sf-takeover-<time>, its cron lines are commented out (#sf-taken-over) or its timer disabled, and nothing is deleted. Give back puts them back.\n\nThe repository key: a vault secret (add it under Keys > Secrets first), or the host's own root-only password file, named by its path, which the controller never reads.`,
    confirm: 'Make the plan',
    fields,
  });
  if (form === null) return;
  if (!form.key_secret === !form.key_file) { notify('Name the repository key once: a vault secret, or the host\'s own password file.', 'error'); return; }
  const creds = (form.credentials || '').split(',').map((s) => s.trim()).filter(Boolean).map((pair) => {
    const i = pair.indexOf('=');
    return i > 0 ? { env: pair.slice(0, i).trim(), secret: pair.slice(i + 1).trim() } : null;
  }).filter(Boolean);
  try {
    const r = await (await postJSON('/api/deploy/backupjobs/take-over', {
      job: j.id, ...(form.key_secret ? { key_secret: form.key_secret } : { key_file: form.key_file }),
      ...(form.repository ? { repository: form.repository } : {}),
      ...(creds.length ? { credentials: creds } : {}),
      sources: form.sources.split(',').map((p) => p.trim()).filter(Boolean) })).json();
    toast(`Moves plan #${r.plan} made: deploy it to take ${j.name} over`);
    for (const n of r.notes || []) notify(n, 'info');
    loadDeploy(); showTab('moves'); loadMoves(r.plan);
  } catch (err) { notify(err.message, 'error'); }
}
async function giveBack(j, name) {
  if (!(await confirmDialog({ title: `Give back ${name}?`, body: `Its cron lines and timer on ${j.runner} run it again, as the host set it up, and the plan's applies leave it alone from now on. A job of this server that took it over keeps running as its plan says: remove its step to stop it. Nothing is deleted.`, confirm: 'Give back' }))) return;
  try {
    const r = await (await postJSON(`/api/deploy/jobs/${j.id}/give-back`, {})).json();
    DP.job = { job: j, title: 'give back', output: r.output }; renderJobPanel(); loadDeploy();
    toast(r.status === 'ok' ? 'Given back' : `give back: ${r.status}`);
  } catch (err) { notify(err.message, 'error'); }
}
async function forgetJob(j) {
  if (!(await confirmDialog({ title: `Stop tracking ${j.name}?`, body: `It keeps running on ${j.runner}, and its snapshots stay.`, confirm: 'Stop tracking' }))) return;
  try { await postJSON(`/api/deploy/jobs/${j.id}/forget`, {}); toast('Forgotten'); loadDeploy(); snapMapsChanged(); } catch (err) { notify(err.message, 'error'); }
}
async function importFound(f) {
  try { await postJSON('/api/deploy/snapjobs/import', { host: f.host, tool: f.tool, config: f.config }); toast(`Imported ${f.name}`); loadDeploy(); snapMapsChanged(); }
  catch (err) { notify(err.message, 'error'); }
}
async function importBackup(f) {
  try { await postJSON('/api/deploy/backupjobs/import', { host: f.host, key: f.key }); toast(`Imported ${f.name}`); loadDeploy(); snapMapsChanged(); }
  catch (err) { notify(err.message, 'error'); }
}
async function lookAsRootBackups(host) {
  toast(`Looking on ${host} as root…`);
  try { const r = await (await postJSON('/api/deploy/backupjobs/probe', { host })).json(); DP.bfound = r.found; renderSnapFound(); loadDeploy(); toast('Done'); }
  catch (err) { notify(err.message, 'error'); }
}
function backupFoundRow(f, ready) {
  const usable = f.readable !== false && !(f.server && !(f.verbs || []).includes('snapshot'));
  const keep = Object.entries(f.keep || {}).map(([k, v]) => `${k} ${v}`).join(', ');
  return el('li', {}, el('div', { class: 'row wrap' }, text('span', f.tool, 'pill unknown'), el('b', { class: 'mono' }, `${f.host}:${f.name}`),
    el('span', { class: 'row tools' },
      ready.has(f.host) && f.readable === false ? button('Look as root', () => lookAsRootBackups(f.host), 'btn ghost sm') : '',
      usable ? button('Import', () => importBackup(f), 'btn sm') : '')),
  text('span', [f.via, (f.repositories || []).concat(f.repository ? [f.repository] : []).join(', '), (f.sources || []).join(', '), keep,
    (f.schedule || []).map((e) => e.unit || e.file).join(', ')].filter(Boolean).join(' · '), 'muted small'),
  f.readable === false ? text('span', ready.has(f.host) ? 'The scan account cannot read it: look as root.' : 'The scan account cannot read it: set up deploy access to look as root.', 'muted small') : '');
}
async function lookAsRoot(host) {
  toast(`Looking on ${host} as root…`);
  try {
    const [rs, rb] = await Promise.allSettled([
      postJSON('/api/deploy/snapjobs/probe', { host }).then((x) => x.json()),
      postJSON('/api/deploy/backupjobs/probe', { host }).then((x) => x.json()),
    ]);
    if (rs.status === 'fulfilled') DP.found = rs.value.found;
    if (rb.status === 'fulfilled') DP.bfound = rb.value.found;
    if (rs.status === 'rejected' && rb.status === 'rejected') throw rs.reason;
    renderSnapFound(); loadDeploy(); snapMapsChanged(); toast('Done');
  } catch (err) { notify(err.message, 'error'); }
}
function foundRow(f, ready) {
  const levels = Object.entries(f.levels || {}).map(([k, v]) => (v === null ? k : `${k} ${v}`)).join(', ');
  const usable = !f.orphan && f.readable !== false && f.root;
  return el('li', {}, el('div', { class: 'row wrap' }, text('span', f.tool, 'pill unknown'), el('b', { class: 'mono' }, `${f.host}:${f.root || f.config}`),
    el('span', { class: 'row tools' },
      ready.has(f.host) && !usable ? button('Look as root', () => lookAsRoot(f.host), 'btn ghost sm') : '',
      usable ? button('Import', () => importFound(f), 'btn sm') : '')),
  text('span', [f.config, f.fstype ? `on ${f.fstype}` : '', levels, f.count ? `${f.count} snapshots, newest ${when(f.newest)}` : '',
    (f.schedule || []).map((e) => e.unit || e.file).join(', ')].filter(Boolean).join(' · '), 'muted small'),
  !usable && !f.orphan ? text('span', ready.has(f.host) ? 'The scan account cannot read it: look as root.' : 'The scan account cannot read it: set up deploy access to look as root.', 'muted small') : '',
  f.orphan && !ready.has(f.host) ? text('span', 'Set up deploy access to look for its config as root.', 'muted small') : '',
  ...(f.fit || []).map(fitLine));
}
function newSnapForm(d) {
  const host = el('select', {}, ...d.access.map((a) => new Option(a.host, a.host))), path = el('input', { type: 'text', class: 'mono', placeholder: '/home' });
  const out = el('div', { class: 'stack' });
  const check = async () => {
    try {
      const a = await getJSON(`/api/deploy/snapjobs/advice?host=${encodeURIComponent(host.value)}&path=${encodeURIComponent(path.value.trim())}`);
      const name = el('input', { type: 'text', class: 'mono', placeholder: 'config name, e.g. home' });
      out.replaceChildren(text('p', `${a.path} is on ${a.fstype || 'an unknown filesystem'} (${a.mount || '?'}). ${a.why}`, a.level === 'crit' ? 'st-failed small' : 'small'),
        a.tool === 'snapper' ? el('div', { class: 'row' }, name, button('Create snapper config', async () => {
          try { const r = await (await postJSON('/api/deploy/snapjobs/snapper', { host: a.host, path: a.path, name: name.value.trim() })).json();
            out.append(outputBlock(r.output)); loadDeploy(); snapMapsChanged(); } catch (err) { notify(err.message, 'error'); }
        }, 'btn sm')) : a.tool === 'rsnapshot' ? button('Plan an rsnapshot step in Moves', () => showTab('moves'), 'btn sm') : '');
    } catch (err) { out.replaceChildren(text('p', err.message, 'st-failed small')); }
  };
  return el('details', { class: 'card stack' }, el('summary', {}, 'New snapshot job'),
    text('p', 'Picks the tool for the folder\'s filesystem: snapper on btrfs, rsnapshot on ext4, xfs and others with hard links.', 'muted small'),
    el('div', { class: 'row wrap' }, host, path, button('Check', check, 'btn ghost sm')), out);
}
function renderSnapFound() {
  const box = $('#dpsnapfound');
  if (!box) return;
  const ready = new Set((DP.data?.access || []).filter((a) => a.state === 'ready').map((a) => a.host));
  const fresh = (DP.found || []).filter((f) => !f.job), backups = (DP.bfound || []).filter((f) => !f.job);
  box.replaceChildren(fresh.length || backups.length ? el('ul', { class: 'dklist' }, ...fresh.map((f) => foundRow(f, ready)), ...backups.map((f) => backupFoundRow(f, ready)))
    : text('p', DP.found ? 'Nothing new found. Scans look at /etc, cron and systemd; Look as root also reads what only root can.' : 'Looking…', 'muted small'));
}

/* ── the tab ────────────────────────────────────────────────────── */
/* The running deploy has its own box, which stays put while the rest of the tab reloads around it. */
function deployBoxes() {
  if (!DP.rest) {
    DP.groupBox = el('div', { id: 'dpgroup', class: 'stack', hidden: true });
    DP.rest = el('div', { class: 'stack' });
    $('#deploybox').replaceChildren(DP.groupBox, DP.rest);
  }
  return DP.rest;
}
async function renderPastJobs(offset = DP.historyOffset) {
  const box = $('#dppastjobs');
  if (!box) return;
  const fresh = latest('pastjobs');
  DP.historyOffset = offset;
  box.setAttribute('aria-busy', 'true');
  try {
    const { runs, more } = await getJSON(`/api/deploy/job-runs?offset=${offset}`);
    if (!fresh() || !box.isConnected) return;
    box.replaceChildren(el('div', { class: 'row wrap' }, el('h3', {}, 'Recent job runs'), el('span', { class: 'grow' }),
      button('Refresh', () => renderPastJobs(0), 'btn ghost sm')),
      runs.length ? el('ul', { class: 'dklist dp-list' }, ...runs.map((r) => {
        const result = r.rc === 0 ? 'ok' : r.rc == null ? 'unknown' : `exit ${r.rc}`;
        return el('li', {}, el('div', { class: 'row wrap' },
          el('b', { class: 'dp-job-name' }, r.name || r.job_id),
          text('span', result, `pill ${r.rc === 0 ? 'protected' : r.rc == null ? 'unknown' : 'broken'}`)),
          el('span', { class: 'muted small', title: stamp(r.end || r.start) },
            [when(r.end || r.start), r.kind, r.runner].filter(Boolean).join(' · ')),
          r.message ? el('details', {}, el('summary', {}, 'Output'), outputBlock(r.message)) : '');
      })) : text('p', 'No job runs reported yet.', 'muted'),
      el('div', { class: 'row wrap' },
        offset ? button('Newer runs', () => renderPastJobs(Math.max(0, offset - 50)), 'btn ghost sm') : '',
        more ? button('Older runs', () => renderPastJobs(offset + 50), 'btn ghost sm') : ''));
  } catch (err) {
    if (fresh()) box.replaceChildren(text('p', err.message, 'st-failed'), button('Retry', () => renderPastJobs(offset), 'btn ghost sm'));
  } finally {
    if (fresh()) box.removeAttribute('aria-busy');
  }
}

const foldKey = (d) => (d.querySelector(':scope > summary')?.textContent || '').replace(/\d+/g, '#');   // "Recent deploys (3)" stays itself at 4

function renderDeploy() {
  const box = deployBoxes();
  if (DP.err) { box.replaceChildren(text('p', DP.err, 'st-failed')); return; }
  const d = DP.data;
  if (!d) { box.replaceChildren(text('p', 'Loading…', 'muted')); return; }
  const scroller = box.closest('.tab'), top = scroller ? scroller.scrollTop : 0;
  const folds = new Map([...box.querySelectorAll('details')].map((x) => [foldKey(x), x.open]));
  const typing = DP.setup?.contains(document.activeElement) ? document.activeElement : null;
  const parts = [el('div', { id: 'dpsetup' }, DP.setup || ''), el('div', { id: 'dpjobpanel', class: 'card stack', hidden: true })];
  const pending = new Map(d.drift.filter((x) => x.kind === 'pending').map((x) => [x.ref, x.text]));
  const past = box.querySelector('#dppastjobs');
  if (DEPLOY_SUB === 'jobs') parts.push(...deployJobs(d, pending));
  else if (DEPLOY_SUB === 'history') parts.push(past || el('section', { id: 'dppastjobs', class: 'stack' }, text('p', 'Loading job runs…', 'muted')), recentDeploys(d));
  else if (DEPLOY_SUB === 'hosts') parts.push(...deployHosts(d));
  else parts.push(...deployOverview(d, pending));
  box.replaceChildren(...parts);
  if (DEPLOY_SUB === 'history' && !past) renderPastJobs();
  for (const x of box.querySelectorAll('details')) if (folds.has(foldKey(x))) x.open = folds.get(foldKey(x));
  typing?.focus();
  renderGroup(); renderJobPanel(); renderSnapFound();
  if (scroller) scroller.scrollTop = top;
  scheduleJobPoll();
}

function deployHosts(d) {
  const hosts = [];
  hosts.push(el('section', { class: 'stack' }, el('h3', {}, 'Deploy access'),
    text('p', 'A host set up here runs scripts the controller signed, as root, and nothing else. Every deploy shows a read-only report before it changes anything.', 'muted small'),
    el('ul', { class: 'dklist' }, ...d.access.map((a) => {
      const actions = deployAccessActions(a, setupForm);
      const li = el('li', {}, el('div', { class: 'row' }, el('b', { class: 'mono' }, a.host),
        text('span', { ready: 'ready', failed: 'setup failed', removed: 'removed', none: 'not set up' }[a.state] || a.state, `pill ${a.state === 'ready' ? 'protected' : a.state === 'failed' ? 'broken' : 'unknown'}`),
        el('span', { class: 'row tools' }, ...actions.map((action) => button(action.label, action.run, action.danger ? 'btn ghost sm danger' : 'btn sm')))),
        a.state === 'failed' && a.detail ? text('span', a.detail.split('\n').slice(-2).join(' '), 'st-failed small') : '');
      li._menu = () => [{ heading: a.host }, ...actions,
        { label: 'Deploy history', run: () => showHistory(a.host) }, { label: 'Copy hostname', run: () => copyText(a.host) }];
      return li;
    }))));
  return [...hosts, updatesSection(d), remoteNodesCard()];
}

function deployJobs(d, pending) {
  const ready = d.access.filter((a) => a.state === 'ready').map((a) => a.host);
  const readySet = new Set(ready);
  const managed = d.jobs.filter((x) => !x.imported);
  const byPlan = new Map();
  for (const j of managed) { if (!byPlan.has(j.plan_id)) byPlan.set(j.plan_id, []); byPlan.get(j.plan_id).push(j); }
  const planName = (id) => (d.plans.find((p) => p.id === id) || {}).name || `deleted plan ${id}`;
  const jobsBox = el('section', { class: 'stack' },
    el('div', { class: 'row wrap' },
      el('h3', {}, 'Managed jobs'),
      el('span', { class: 'grow' }),
      byPlan.size && ready.length && can('deploy.report') ? button('Refresh status', () => refreshHostJobs(null), 'btn ghost sm') : ''));
  if (byPlan.size && d.settings && !d.settings.report_url) {
    jobsBox.append(el('div', { class: 'dp-report-note small' },
      text('span', 'No Report URL is configured — hosts cannot push live progress by themselves. Use Refresh status to pull live unit & byte progress, or ', 'muted'),
      button('set Report URL in Overview', () => {
        window.DEPLOY_LINK_SUB = 'deploy';
        showTab('deploy');
        const det = DP.settingsForm?.closest('details') || DP.settingsForm;
        if (det) { det.open = true; det.scrollIntoView({ block: 'start', behavior: 'smooth' }); }
      }, 'link bold')));
  }
  const needsReconcile = can('deploy.report') && Date.now() - DP.autoRefreshAt > 60000 && managed.some((j) =>
    readySet.has(j.runner) && ((j.live && Date.now() / 1000 - (j.live.at || 0) > 60) || !d.settings?.report_url));
  if (needsReconcile) {
    DP.autoRefreshAt = Date.now();
    setTimeout(() => refreshHostJobs(null, { quiet: true }), 150);
  }
  for (const [pid, js] of byPlan) {
    const name = planName(pid), title = `move plan "${name}"`;
    const pend = pending.get(`p${pid}`);
    jobsBox.append(el('section', { class: 'dp-plan stack' },
      el('div', { class: 'row wrap' }, el('b', { class: 'dp-job-name' }, name),
        text('span', `${js.length} job${js.length === 1 ? '' : 's'} deployed`, 'muted small'),
        pend ? text('span', pend, 'pill local-only') : '',
        el('span', { class: 'row tools' }, button('Dry run', () => startDeploy('jobs', pid, 'report', title), 'btn sm'),
          button('Remove from hosts…', () => startDeploy('jobs', pid, 'report', `remove the jobs of "${name}"`, { remove: true }), 'btn ghost sm danger'))),
      el('ol', { class: 'chtasks' }, ...js.map(jobRow))));
  }
  if (!byPlan.size) jobsBox.append(text('p', 'No managed jobs deployed yet.', 'muted'));
  const undeployed = d.plans.filter((p) => !byPlan.has(p.id));
  if (undeployed.length) jobsBox.append(el('details', { class: 'card' }, el('summary', {}, `Undeployed plans (${undeployed.length})`),
    el('ul', { class: 'dklist dp-list' }, ...undeployed.map((p) => el('li', {}, el('div', { class: 'row wrap' },
      el('b', { class: 'dp-job-name' }, p.name), button('Dry run', () => startDeploy('jobs', p.id, 'report', `move plan "${p.name}"`), 'btn sm')))))));
  const imported = d.jobs.filter((x) => x.imported);
  const importedJobs = el('section', { class: 'stack' }, el('h3', {}, 'Imported jobs'),
    imported.length ? el('ol', { class: 'chtasks' }, ...imported.map(jobRow)) : text('p', 'No imported jobs yet.', 'muted'),
    el('details', { class: 'card' }, el('summary', {}, 'Find or add a job'),
      el('div', { id: 'dpsnapfound' }),
      ready.length ? el('div', { class: 'row wrap' }, ...ready.map((h) => button(`Look on ${h} as root`, () => lookAsRoot(h), 'btn ghost sm'))) : '',
      DP.newSnap || (DP.newSnap = newSnapForm(d))));
  return [jobsBox, importedJobs];
}

function deployOverview(d, pending) {
  const parts = [];
  if (d.alerts?.length) {
    parts.push(el('section', { class: 'stack' }, el('h3', {}, `Alerts (${d.alerts.length})`), el('ul', { class: 'mvcheck' },
      ...d.alerts.map((a) => el('li', { class: a.kind.includes('fail') ? 'lv-crit' : 'lv-warn' }, `${a.title}${a.message ? ': ' + a.message : ''} · since ${when(a.first_at)}`)))));
  }
  // shares
  const shareHosts = [...new Set([...d.deployed.filter((x) => x.kind === 'shares').map((x) => x.ref), ...(d.share_hosts || [])])].sort();
  parts.push(el('section', { class: 'stack' }, el('div', { class: 'row' }, el('h3', {}, 'Shares'), el('span', { class: 'grow' }),
    button('+ New share', () => openShareWizard({}), 'btn ghost sm')),
    shareHosts.length ? el('ul', { class: 'dklist' }, ...shareHosts.map((h) => {
      const dep = d.deployed.find((x) => x.kind === 'shares' && x.host === h && x.ref === h);
      return el('li', {}, el('div', { class: 'row wrap' }, el('b', { class: 'mono' }, h),
        text('span', dep ? `deployed ${when(dep.at)} · clients: ${(dep.detail.clients || []).join(', ') || 'none'}` : 'not deployed', 'muted small'),
        pending.get(h) ? text('span', 'design changed', 'pill local-only') : '',
        el('span', { class: 'row tools' }, button('Check', () => deployShares(T.docs.get(h) || { host: h }), 'btn ghost sm'),
          button('Deploy (report first)…', () => startDeploy('shares', h, 'report', `shares of ${h}`), 'btn sm'))));
    })) : text('p', 'No shares designed yet. Add one with + New share, then deploy it here.', 'muted small')));
  // schedules deleted while installed (older versions allowed it): a timer still runs them as root
  const orphans = [...new Set(d.drift.filter((x) => x.deleted).map((x) => x.schedule))];
  if (orphans.length) {
    parts.push(el('section', { class: 'stack' }, el('h3', {}, 'Deleted schedules still on hosts'),
      el('ul', { class: 'dklist' }, ...orphans.map((sid) => el('li', {}, el('div', { class: 'row wrap' }, el('b', {}, `schedule #${sid}`),
        text('span', d.drift.filter((x) => x.schedule === sid).map((x) => x.host).join(', '), 'muted small'),
        el('span', { class: 'row tools' }, button('Uninstall', () => startDeploy('schedules', sid, 'apply', `uninstall deleted schedule #${sid}`, { remove: true }), 'btn ghost sm danger'))))))));
  }
  // drift
  const changed = d.drift.filter((x) => x.kind === 'changed');
  parts.push(el('section', { class: 'stack' }, el('h3', {}, 'Drift'),
    changed.length ? el('ul', { class: 'mvcheck' }, ...changed.map((x) => el('li', { class: 'lv-warn' }, `${x.host}: ${x.text}`)))
      : text('p', 'Nothing deployed was changed by hand, as of each host\'s last scan.', 'muted small')));

  return [...parts, el('details', { class: 'card' }, el('summary', {}, 'Deploy settings'), settingsForm(d.settings))];
}

function recentDeploys(d) {
  // Recent deploys (groups from engine.py recent, with mode, state, hosts and click-to-view/retry)
  const groupsList = d.groups || [];
  return el('details', { class: 'card' }, el('summary', {}, `Recent deploys (${groupsList.length})`),
    groupsList.length ? el('ul', { class: 'dklist' }, ...groupsList.map((g) => {
      const statePill = text('span', g.state, `pill ${{ ok: 'protected', failed: 'broken', incomplete: 'local-only', running: 'local-only', cancelled: 'unknown', interrupted: 'broken' }[g.state] || 'unknown'}`);
      const hostPills = (g.hosts || []).map((h) => text('span', `${h.host}: ${h.status}`, `pill small ${{ ok: 'protected', failed: 'broken', incomplete: 'local-only', running: 'local-only', skipped: 'unknown' }[h.status] || 'unknown'}`));
      const item = el('li', {},
        el('div', { class: 'row wrap' },
          button(`${stamp(g.started_at)} · ${g.title || (g.kind + ' ' + (g.ref || ''))} · ${g.mode}`, () => openGroup(g.group_id, g.title, g.kind, g.ref, g.mode, g.options), 'link small bold'),
          statePill,
          el('span', { class: 'row wrap' }, ...hostPills)));
      return item;
    })) : text('p', 'No deploys yet.', 'muted small'));

}

async function showHistory(host) {
  try {
    const { runs } = await getJSON(`/api/deploy/runs?host=${encodeURIComponent(host)}&limit=30`);
    DP.job = { job: { name: `deploy history of ${host}` }, title: '', output: runs.map((r) => `${stamp(r.started_at)}  ${r.kind} ${r.ref || ''}  ${r.mode}  ${r.status}${r.confirmed_at ? ' (confirmed: ' + (r.host_exit === 0 ? 'ok' : 'exit ' + r.host_exit) + ')' : ''}`).join('\n') || 'nothing yet' };
    renderJobPanel();
  } catch (err) { notify(err.message, 'error'); }
}

function settingsForm(s) {
  if (DP.settingsForm) return DP.settingsForm;
  const f = (v, attrs) => { const i = el('input', { type: 'text', autocomplete: 'off', class: 'mono', ...attrs }); i.value = v || ''; return i; };
  const url = f(s.report_url, { placeholder: `e.g. https://10.42.0.100:8443 (how hosts reach this server)` });
  const a = s.alerts;
  const nUrl = f(a.ntfy.url, { placeholder: 'https://ntfy.sh' }), nTopic = f(a.ntfy.topic, { placeholder: 'topic' }), nTok = f(a.ntfy.token, { placeholder: 'token (optional)', type: 'password' });
  const gUrl = f(a.gotify.url, { placeholder: 'https://gotify.example' }), gTok = f(a.gotify.token, { placeholder: 'app token', type: 'password' });
  const wUrl = f(a.webhook.url, { placeholder: 'https://… (JSON POST)' });
  const sm = a.sms || {};
  const sUrl = f(sm.url, { placeholder: 'https://sms-gateway.example/send' }), sTok = f(sm.token, { placeholder: 'bearer token (optional)', type: 'password' });
  const sFrom = f(sm.from_number, { placeholder: 'from (+15551234567)' }), sTo = f(sm.to_number, { placeholder: 'to (+15557654321)' });
  const res = el('input', { type: 'checkbox' }); res.checked = a.notify_resolved !== false;
  const msg = el('p', { class: 'muted small', hidden: true });
  const body = () => ({ report_url: url.value.trim(), alerts: { ntfy: { url: nUrl.value.trim(), topic: nTopic.value.trim(), token: nTok.value },
    gotify: { url: gUrl.value.trim(), token: gTok.value }, webhook: { url: wUrl.value.trim() },
    sms: { url: sUrl.value.trim(), token: sTok.value, from_number: sFrom.value.trim(), to_number: sTo.value.trim() }, notify_resolved: res.checked } });
  const save = async () => {
    try { await api('/api/deploy/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body()) }); msg.hidden = false; msg.className = 'st-ok small'; msg.textContent = 'Saved.'; return true; }
    catch (err) { msg.hidden = false; msg.className = 'st-failed small'; msg.textContent = err.message; return false; }
  };
  const row = (label, ...inputs) => el('label', { class: 'field col' }, el('span', {}, label), el('div', { class: 'row' }, ...inputs));
  const form = el('details', { class: 'card stack' }, el('summary', {}, 'Reporting and alerts'),
    row('Report URL: jobs post each run here', url),
    !s.report_url && !/^(localhost|127\.)/.test(location.hostname) ? button(`Use ${location.origin}`, () => { url.value = location.origin; }, 'btn ghost sm') : '',
    text('p', 'Without it, runs still reach this server with the next scan of each host. Alerts (failed or stale jobs, verify differences, drift) always show here; they can also be pushed:', 'muted small'),
    row('ntfy', nUrl, nTopic, nTok), row('Gotify', gUrl, gTok), row('Webhook', wUrl), row('SMS', sUrl, sTok, sFrom, sTo),
    el('label', { class: 'check' }, res, 'also notify when an alert resolves'),
    el('div', { class: 'row end' }, button('Send a test', async () => {
      if (!(await save())) return;
      try { const r = await (await postJSON('/api/deploy/settings/test', {})).json(); msg.textContent = r.sent.join(' · '); msg.className = 'muted small'; }
      catch (err) { msg.textContent = err.message; msg.className = 'st-failed small'; }
    }, 'btn sm'), button('Save', save, 'btn pri sm')), msg);
  DP.settingsForm = form;
  return form;
}
