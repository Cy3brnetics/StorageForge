'use strict';
/* The optional agent on the Keys page (docs/agent.md, routes_agent.py): which hosts run one, in which mode, and which signed plugins of
   the release each runs. A plugin that declares a privilege takes an admin; the files plugin is root on its host in effect, and this is
   where it is switched on, so that is said here first, in plain words, before it can be ticked. Loaded after kernel.js and app.js. */

function agentPluginRow(p, on) {
  const box = sfNode('input', { type: 'checkbox', value: p.name, 'aria-label': `Run the ${p.name} plugin` });
  if (on) box.checked = true;
  const warn = p.root_in_effect ? sfNode('p', { class: 'st-failed small' }, sfNode('b', {}, 'Root on this host in effect. '), p.note.replace(/^ROOT ON THIS HOST IN EFFECT\.\s*/, '')) : null;
  return sfNode('label', { class: 'stack' }, sfNode('span', { class: 'row' }, box, sfNode('b', {}, p.name),
    p.privileged ? sfNode('span', { class: 'muted small' }, ' · takes an admin') : null),
  warn || sfNode('span', { class: 'muted small' }, p.note));
}

// running: the plugins its manifest in force names, which switching on again asks nothing; ticked: the ones on record, which are those,
// or, while a manifest Set up again set aside stands unreplaced, the ones this controller last applied there (sfagent.plugins_of)
function agentPluginsForm(host, plugins, running, ticked = running) {
  const rows = plugins.map((p) => agentPluginRow(p, ticked.includes(p.name)));
  const go = sfNode('button', { type: 'submit', class: 'btn pri sm' }, 'Run these plugins');
  const form = sfNode('form', { class: 'stack' }, ...rows, go);
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const chosen = [...form.querySelectorAll('input[type=checkbox]')].filter((b) => b.checked).map((b) => b.value);
    const root = plugins.filter((p) => p.root_in_effect && chosen.includes(p.name) && !running.includes(p.name));
    if (root.length && !(await confirmDialog({ title: `Give the agent on ${host} root in effect?`, danger: true, confirm: 'Switch it on',
      body: `${root.map((p) => p.note).join('\n\n')}\n\nIt is written to the audit log with your name, and only an admin can do it.` }))) return;
    try {
      const got = await (await postJSON(`/api/agents/${encodeURIComponent(host)}/plugins`, { plugins: chosen }, { busy: go })).json();
      // an ML-DSA-87 key the apply could not pin is never a plain success (sfagent.learn_mldsa)
      const pqBad = AGENT_MLDSA_WARN.includes(got.mldsa);
      notify(got.warning ? `${host}: plugins set. ${got.warning}` : `${host}: plugins set (manifest ${got.counter}).`, pqBad ? 'error' : 'info');
    } catch (err) { notify(err.message, 'error'); }
    loadAgents();
  });
  return form;
}

// oldTunnel: why the agent predates the post-quantum tunnel and what becomes of its host meanwhile, a finished sentence from
// /api/agents (agentwatch.old_tunnels: SSH, or nothing at all on a monitoring-only host), or nothing. batchSig: why its batches are
// refused for their ML-DSA-87 signature (agentwatch.batch_signatures: its key not pinned yet, or another key held for an admin), or nothing
function agentLine(a, oldTunnel, batchSig) {
  const cls = a.state === 'running' ? 'st-ok' : a.state === 'wiped' || a.state === 'failed' ? 'st-failed' : 'muted';
  const mode = a.mode === 'monitoring' ? 'monitoring only: no change plans, deploys, Moves, sends, clone, holds or quarantine; the console turns SSH on for one session' : 'beside SSH';
  return sfNode('p', {}, sfNode('b', {}, a.host), ' · ', sfNode('span', { class: cls }, a.state), ` · ${mode}`,
    a.runtime ? ` · ${a.runtime}` : '', a.fingerprint ? sfNode('span', { class: 'muted small' }, ` · ${a.fingerprint}`) : null,
    a.mldsa_key ? sfNode('span', { class: 'muted small' }, ` · ML-DSA-87 ${a.mldsa_key}`) : null,
    a.detail ? sfNode('span', { class: a.state === 'failed' || a.state === 'wiped' ? 'st-failed small' : 'muted small' }, ` · ${a.detail}`) : null,
    oldTunnel ? sfNode('span', { class: 'st-failed small' }, ` · ${oldTunnel}`) : null,
    batchSig ? sfNode('span', { class: 'st-failed small' }, ` · ${batchSig.note}`) : null);
}

function agentMonitoringForm() {
  const host = sfNode('input', { required: true, maxlength: 100, autocomplete: 'off', spellcheck: false });
  const address = sfNode('input', { required: true, maxlength: 255, autocomplete: 'off', spellcheck: false });
  const port = sfNode('input', { type: 'number', min: 1, max: 65535, value: 22, required: true });
  const arch = sfNode('select', {}, new Option('x86-64', 'x86_64'), new Option('ARM64', 'aarch64'));
  const label = (name, field) => sfNode('label', { class: 'sf-field' }, sfNode('span', {}, name), field);
  const submit = sfNode('button', { type: 'submit', class: 'btn pri sm' }, 'Register host');
  const form = sfNode('form', { class: 'stack' },
    label('Host name', host), label('SSH address', address), label('SSH port', port), label('Architecture', arch), submit);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      const res = await postJSON('/api/agents/monitoring', {
        host: host.value.trim(), address: address.value.trim(), port: Number(port.value), arch: arch.value,
      }, { busy: submit });
      const registered = await res.json();
      await loadAgents();
      notify(`${registered.host} registered. Open its setup instructions to continue.`);
    } catch (err) { notify(err.message, 'error'); }
  });
  return sfNode('details', {}, sfNode('summary', {}, 'Register a monitoring-only Linux host'), form);
}

// again: the host's agent is enrolled, and is being set up again in place (routes_agent.api_agent_setup_again): the same setup, run by
// hand, and its line sent to setup-again, which takes it only from the same machine and keeps the agent's identity. keys.manage.
// Otherwise the line adopts the host, which pins its host key and takes an admin. open: shown open, where Set up again is the action.
function agentMonitoringSetup(host, again = false, open = false) {
  const path = `/api/agents/${encodeURIComponent(host)}`;
  const panel = sfNode('div', { class: 'stack' });
  const load = button('Get setup instructions', async () => {
    try {
      const setup = await getJSON(`${path}/setup`);
      const script = button('Download setup script', () => {
        const url = URL.createObjectURL(new Blob([setup.script], { type: 'text/plain' }));
        const a = sfNode('a', { href: url, download: 'storageforge-agent-setup.sh' });
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 2000);
      }, 'btn ghost sm');
      const program = button('Download storageforge-agentctl', () =>
        download(`/api/agents/program/${encodeURIComponent(setup.arch)}`, 'storageforge-agentctl'), 'btn ghost sm');
      panel.replaceChildren(sfNode('p', {}, setup.how), sfNode('div', { class: 'row wrap' }, script, program));
    } catch (err) { panel.replaceChildren(sfNode('p', { class: 'st-failed' }, err.message)); }
  }, 'btn ghost sm');
  const kids = [sfNode('summary', {}, again ? 'Set up again' : 'Set up monitoring'), load, panel];
  if (again) {
    kids.splice(1, 0, sfNode('p', { class: 'muted small' }, 'Run this release\'s setup on the host by hand, then paste the line it prints. The agent '
      + 'stays enrolled with its keys: the line is taken only from the machine and host key on record, the controller\'s ML-DSA-87 key is pinned '
      + 'there, and its plugins are applied again.'));
    const line = sfNode('textarea', { required: true, maxlength: 2000, rows: 2, spellcheck: false, autocomplete: 'off' });
    const submit = sfNode('button', { type: 'submit', class: 'btn pri sm' }, 'Set up again');
    const form = sfNode('form', { class: 'stack' },
      sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Line beginning storageforge-agent-adopt'), line), submit);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      try {
        const got = await (await postJSON(`${path}/setup-again`, { line: line.value.trim() }, { busy: submit })).json();
        agentSetUpAgainSaid(got.host, got.mldsa_key, got.warning);
        await loadAgents();
      } catch (err) { notify(err.message, 'error'); }
    });
    kids.push(form);
  } else if (can('agent.privilege')) {
    const line = sfNode('textarea', { required: true, maxlength: 2000, rows: 2, spellcheck: false, autocomplete: 'off' });
    const confirmed = sfNode('input', { type: 'checkbox', required: true });
    const submit = sfNode('button', { type: 'submit', class: 'btn pri sm' }, 'Adopt host');
    const form = sfNode('form', { class: 'stack' },
      sfNode('label', { class: 'sf-field' }, sfNode('span', {}, 'Line beginning storageforge-agent-adopt'), line),
      sfNode('label', { class: 'check' }, confirmed, 'I compared the key in this line with the host’s own SSH public key.'),
      submit);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      try {
        const res = await postJSON(`${path}/adopt`, { line: line.value.trim() }, { busy: submit });
        const adopted = await res.json();
        await loadAgents();
        notify(`${adopted.host}: ${adopted.state}.`);
      } catch (err) { notify(err.message, 'error'); }
    });
    kids.push(form);
  }
  const box = sfNode('details', { class: 'stack' }, ...kids);
  if (open) box.open = true;
  return box;
}

// What learn_mldsa answers when it pinned nothing: an agentctl from before ML-DSA-87, no key made yet, or a key that is not one
const AGENT_MLDSA_WARN = ['old-agentctl', 'none', 'refused'];

// warning: the answer's, or the agent's line where a set-up-again job ended (it keeps what is to be done still, as 'set up again: ...')
function agentSetUpAgainSaid(host, mldsaKey, warning) {
  warning = String(warning || '').replace(/^set up again: /, '');
  if (warning || !mldsaKey) notify(`${host}: set up again. ${warning || 'The agent\'s ML-DSA-87 key is not pinned yet.'}`, 'error');
  else notify(`${host}: set up again: post-quantum signatures both ways (the agent's ML-DSA-87 key ${mldsaKey}).`);
}

/* Set up again through deploy access runs as a background job (sfagent.start_setup_again). Its line says `detail` (the answer's) until
   it ends; the end leaves nothing there, or what went wrong, or what is to be done still (a stopped agent, a plugin left out). Polled
   from /api/agents, as an install is. */
async function agentSetUpAgain(a) {
  if (!(await confirmDialog({ title: `Set the agent on ${a.host} up again?`, confirm: 'Set up again',
    body: 'The setup runs again as a signed deploy through the host\'s deploy access: it installs this release\'s storageforge-agentctl and pins the '
      + 'controller\'s ML-DSA-87 key beside the key it pinned before. Then the agent\'s plugins are applied again, which pins its own ML-DSA-87 key and '
      + 'moves it to the current image. The agent stays enrolled with its keys; a host that pinned another controller is refused. A manifest on the host '
      + 'that is not this controller\'s own copy is set aside, and the agent runs nothing until a manifest is applied.' }))) return;
  try {
    const r = await (await postJSON(`/api/agents/${encodeURIComponent(a.host)}/setup-again`, {})).json();
    notify(`${r.host}: setting the agent up again (job group ${r.group_id}).`);
    await loadAgents();
    for (let i = 0; i < AGENT_POLL_MAX; i++) {
      await new Promise((ok) => setTimeout(ok, AGENT_POLL_MS));
      let now;
      try { now = ((await getJSON('/api/agents')).agents || []).find((x) => x.host === r.host); } catch { continue; }
      if (!now || now.detail === r.detail) continue;
      agentSetUpAgainSaid(r.host, now.mldsa_key, now.detail);
      await loadAgents();
      return;
    }
    notify(`${r.host}: setting up again (job group ${r.group_id}) is still running. Its runs are listed on the Deploy page.`);
  } catch (err) { notify(err.message, 'error'); }
}

// The states sfagent.switch can turn off and sfagent.start_install sets up from. A wiped host takes an admin as well (roadmap 11.3).
const AGENT_UNENROLLED = ['on', 'needs-podman', 'failed', 'removed'];
const AGENT_POLL_MS = window.SF_AGENT_POLL_MS || 2000;            // a test may make it shorter
const AGENT_POLL_MAX = 900;                                       // half an hour at 2 s: an install that pulls an image or Podman takes minutes

async function agentSwitch(host, on) {
  try {
    const got = await (await api(`/api/agents/${encodeURIComponent(host)}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: on }) })).json();
    notify(on ? `${got.host}: agent switched on. Install it from its line under Agents.` : `${got.host}: agent switched off.`);
  } catch (err) { notify(err.message, 'error'); }
  await loadAgents();
}

/* The two choices an install takes, asked before anything reaches the host: whether Podman may be installed where no runtime is, and
   whether the host may take a controller key other than the one it pinned. Resolves to the body to post, or null when cancelled. */
function agentInstallDialog(a) {
  return new Promise((resolve) => {
    const id = `sf-dlg-${++sfSeq}`;
    let answer = null;
    const podman = sfNode('input', { type: 'checkbox' });
    const accept = sfNode('input', { type: 'checkbox' });
    podman.checked = a.state === 'needs-podman';
    const no = sfNode('button', { type: 'button', class: 'sf-btn ghost' }, 'Cancel');
    const form = sfNode('form', { method: 'dialog' },
      sfNode('h2', { id }, `Install the agent on ${a.host}?`),
      sfNode('p', {}, 'The setup runs as a signed deploy through the host\'s deploy access, then the agent is enrolled and its key pinned here.'),
      a.state === 'wiped' ? sfNode('p', { class: 'st-failed' }, 'The agent on this host was wiped. Look at the host before enrolling one there again.') : null,
      a.detail ? sfNode('p', { class: 'muted small' }, a.detail) : null,
      sfNode('label', { class: 'check' }, podman, 'Install Podman first if the host has no container runtime (with its own package manager; the agent then runs under it without root)'),
      sfNode('label', { class: 'check' }, accept, 'Accept a new controller key on the host (it pinned another one: only when you know why it changed)'),
      sfNode('div', { class: 'sf-actions' }, no, sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Install')));
    const dlg = sfModal(form, id);
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      answer = { install_podman: podman.checked, accept_new_key: accept.checked };
      dlg.close();
    });
    no.addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => resolve(answer));
  });
}

/* An install runs as a background job (sfagent.start_install), and its end is the agent's new state: start_install puts the host back
   to 'on', and install leaves it running, needs-podman or failed. Polled from /api/agents, which everyone who sees this list may read. */
async function agentFollowInstall(host, gid) {
  for (let i = 0; i < AGENT_POLL_MAX; i++) {
    await new Promise((r) => setTimeout(r, AGENT_POLL_MS));
    let a;
    try { a = ((await getJSON('/api/agents')).agents || []).find((x) => x.host === host); } catch { continue; }    // one lost answer ends nothing
    if (!a || a.state === 'on') continue;
    const bad = a.state !== 'running';
    notify(`${host}: install ${bad ? 'stopped' : 'finished'}: ${a.state}${a.detail ? `. ${a.detail}` : ''}`, bad ? 'error' : 'info');
    await loadAgents();
    return a;
  }
  notify(`${host}: the install (job group ${gid}) is still running. Its runs are listed on the Deploy page.`);
  return null;
}

async function agentInstall(a) {
  const body = await agentInstallDialog(a);
  if (!body) return;
  try {
    const r = await (await postJSON(`/api/agents/${encodeURIComponent(a.host)}/install`, body)).json();
    notify(`${r.host}: install started (job group ${r.group_id}).`);
    await loadAgents();
    await agentFollowInstall(r.host, r.group_id);
  } catch (err) { notify(err.message, 'error'); }
}

/* What a lifecycle verb answered, in words. status and check answer with no state of their own (sfagent.lifecycle, agentguard.check),
   so each has its own sentence; a key that does not match, a check that found something, and a check that wiped the agent are errors. */
function agentVerbResult(host, verb, r) {
  if (verb === 'status') {
    const bits = [r.running ? 'running' : 'not running', r.key_matches ? 'its key matches the pinned one' : 'its key does NOT match the pinned one'];
    if (!r.enrolled_there) bits.push('the host says it is not enrolled');
    return { text: `${host}: status: ${bits.join(', ')}.`, bad: !r.running || !r.key_matches || !r.enrolled_there, findings: [] };
  }
  if (verb === 'check') {
    const findings = (r.findings || []).map((f) => (typeof f === 'string' ? f : JSON.stringify(f)));
    if (!r.checked) return { text: `${host}: not checked: ${r.why || 'no reason given'}`, bad: true, findings };
    if (r.clean) return { text: `${host}: check: clean.`, bad: false, findings };
    return { text: `${host}: check: ${findings.length} finding(s)${r.wiped ? '; the agent was wiped' : ''}.`, bad: true, findings };
  }
  // started with no manifest (sfagent.lifecycle): it runs nothing until its Plugins are saved, which is no plain success
  if (r.warning) return { text: `${host}: ${verb}: ${r.state}. ${r.warning}`, bad: true, findings: [] };
  return { text: `${host}: ${verb}: ${r.state}`, bad: false, findings: [] };
}

const AGENT_SAID = {};          // the last answer to Status or Check per host, kept under its line when the list is drawn again

function agentSaid(said) {
  return [sfNode('p', { class: said.bad ? 'st-failed small' : 'muted small' }, said.text),
    ...(said.findings.length ? [sfNode('details', { open: true }, sfNode('summary', {}, 'Findings'), sfNode('ul', {}, ...said.findings.map((f) => sfNode('li', {}, f))))] : [])];
}

function agentLifecycle(a) {
  if (!can('keys.manage')) return null;
  const enc = encodeURIComponent(a.host);
  const result = sfNode('div', { class: 'stack' }, ...(AGENT_SAID[a.host] ? agentSaid(AGENT_SAID[a.host]) : []));
  const runOp = async (verb) => {
    try {
      const r = await (await postJSON(`/api/agents/${enc}/${verb}`, {})).json();
      const said = agentVerbResult(a.host, verb, r);
      notify(said.text, said.bad ? 'error' : 'info');
      if (verb === 'status' || verb === 'check') AGENT_SAID[a.host] = said;
      result.replaceChildren(...agentSaid(said));
      if (verb !== 'status') await loadAgents();
    } catch (err) { notify(err.message, 'error'); }
  };
  const btns = [];
  const installable = a.mode !== 'monitoring' && (AGENT_UNENROLLED.includes(a.state) || (a.state === 'wiped' && can('agent.privilege')));
  if (installable) btns.push(button(a.state === 'wiped' ? 'Enroll again' : 'Install', () => agentInstall(a), 'btn pri sm'));
  if (a.state === 'stopped') btns.push(button('Start', () => runOp('start'), 'btn sm'));
  if (a.state === 'running') {
    btns.push(button('Restart', () => runOp('restart'), 'btn ghost sm'));
    btns.push(button('Stop', () => runOp('stop'), 'btn ghost sm'));
  }
  if (['running', 'stopped', 'failed'].includes(a.state) && a.fingerprint) btns.push(button('Status', () => runOp('status'), 'btn ghost sm'));
  if (a.state === 'running' || a.state === 'stopped') btns.push(button('Check', () => runOp('check'), 'btn ghost sm'));
  // in place, keeping the agent's identity: prominent where its storageforge-agentctl predates ML-DSA-87 or its key is not pinned.
  // A monitoring-only host is set up again by hand, from the panel under its line
  if (a.mode !== 'monitoring' && (a.state === 'running' || a.state === 'stopped') && a.fingerprint) {
    btns.unshift(button('Set up again', () => agentSetUpAgain(a), a.setup_again || !a.mldsa_key ? 'btn pri sm' : 'btn ghost sm'));
  }
  if (a.mldsa_pending && can('agent.privilege')) {
    btns.push(button('Accept new ML-DSA-87 key', async () => {
      if (!(await confirmDialog({ title: `Accept another ML-DSA-87 key for the agent on ${a.host}?`, confirm: 'Accept', danger: true,
        body: `The agent came back with ${a.mldsa_pending}; ${a.mldsa_key || 'no key'} is pinned. From the next batch on only the new key's signatures count. Accept it only if you know why the agent's key changed.` }))) return;
      try {
        // the key shown here, and no other: one that changed since is refused (409) and the list is read again
        await postJSON(`/api/agents/${enc}/mldsa/accept`, { expect: a.mldsa_pending });
        notify(`${a.host}: the agent's new ML-DSA-87 key is pinned.`);
        await loadAgents();
      } catch (err) {
        notify(err.message, 'error');
        await loadAgents();          // the key waiting may have changed: the line then shows the one there is now, to ask again
      }
    }, 'btn ghost sm danger'));
  }
  if (a.mode !== 'monitoring' && AGENT_UNENROLLED.includes(a.state)) btns.push(button('Switch off', () => agentSwitch(a.host, false), 'btn ghost sm'));
  if (a.state !== 'removed') {
    btns.push(button('Remove', async () => {
      if (!(await confirmDialog({ title: `Remove the agent on ${a.host}?`, confirm: 'Remove', danger: true,
        body: 'Forgets its pinned key here, then stops and removes the agent, its accounts and its sudoers line on the host.' }))) return;
      try {
        const r = await (await api(`/api/agents/${enc}`, { method: 'DELETE' })).json();
        const problems = r.problems || [];
        if (problems.length) notify(`${a.host}: removed here, with problems on the host: ${problems.join('; ')}`, 'error');
        else notify(`${a.host}: agent removed.`);
        await loadAgents();
      } catch (err) { notify(err.message, 'error'); }
    }, 'btn ghost sm danger'));
  }
  return sfNode('div', { class: 'stack' }, sfNode('div', { class: 'row wrap' }, ...btns), result);
}

const AGENT_PEER_COUNTS = ['batches', 'records', 'gaps', 'lost', 'repeats', 'malformed', 'over_quota'];

function agentPeerLine(peer) {
  if (!peer.heard) return sfNode('p', { class: 'muted small' }, 'The receiver has not heard from this agent.');
  const warn = (peer.gaps || 0) > 0 || (peer.lost || 0) > 0;
  return sfNode('p', { class: warn ? 'st-failed small' : 'muted small' }, 'Last heard ', timeEl(peer.last_seen),
    ` · ${AGENT_PEER_COUNTS.map((k) => `${k.replace('_', ' ')} ${peer[k] || 0}`).join(' · ')}`, peer.version ? ` · version ${peer.version}` : '',
    peer.tunnel ? ` · tunnel ${peer.tunnel}` : '',
    peer.needs_pq_tunnel ? sfNode('span', { class: 'st-failed' }, ` · ${peer.pq_tunnel_note || 'needs the post-quantum tunnel: install the new agent image'}`) : '');
}

function agentTable(heads, rows) {
  return sfNode('table', { class: 'tbl small' }, sfNode('thead', {}, sfNode('tr', {}, ...heads.map((h) => sfNode('th', {}, h)))),
    sfNode('tbody', {}, ...rows.map((cells) => sfNode('tr', {}, ...cells.map((c) => sfNode('td', {}, c))))));
}

function agentDisks(disks) {
  return agentTable(['Disk', 'Model', 'SMART', 'Temp', 'I/O errors', 'SSH scan', 'Read'], disks.map((d) => {
    const h = d.health || {};
    return [d.dev, h.model || '', h.smart || d.error || '', h.temp != null ? `${h.temp} °C` : '', d.ioerr != null ? String(d.ioerr) : '',
      (d.scan || {}).smart || '', timeEl(d.at)];
  }));
}

function agentFiles(files) {
  return agentTable(['When', 'Action', 'Path', 'By'], files.slice(0, 30).map((f) => [timeEl(f.at), f.action, f.path,
    `${f.process || ''}${f.user ? ` as ${f.user}` : ''}${f.hand_edit ? ' (managed file)' : ''}`]));
}

function agentWatching(w) {
  const kids = [sfNode('p', { class: 'small' }, `Watching ${(w.filesystems || []).map((f) => f.target).join(', ') || 'nothing'}`)];
  if ((w.refused || []).length) kids.push(sfNode('p', { class: 'st-failed small' }, `Refused: ${w.refused.map((r) => `${r.target} (${r.why})`).join('; ')}`));
  if (w.error) kids.push(sfNode('p', { class: 'st-failed small' }, `Error: ${w.error}`));
  return kids;
}

function agentGrants(grants) {
  return sfNode('ul', {}, ...grants.map((g) => sfNode('li', {}, timeEl(g.opened_at), ` · ${g.opened_by} as ${g.user} · `,
    g.closed_at ? sfNode('span', {}, 'closed ', timeEl(g.closed_at)) : sfNode('span', { class: 'st-failed' }, 'open'),
    g.detail ? ` · ${g.detail}` : '')));
}

function agentHealth(h) {
  const r = h.reading || {};
  const mem = r.memory || {};
  const bits = [];
  if (r.load) bits.push(`load ${r.load.join(' ')}`);
  if (mem.MemTotal && mem.MemAvailable != null) bits.push(`memory ${Math.round(100 - (100 * mem.MemAvailable) / mem.MemTotal)}% used`);
  if (r.cpu_busy_pct != null) bits.push(`CPU ${r.cpu_busy_pct}% busy`);
  for (const m of r.md || []) bits.push(`${m.name} ${m.level} ${m.degraded ? 'DEGRADED' : m.state}`);
  for (const z of r.zfs || []) bits.push(`pool ${z.pool} ${z.state}`);
  if (r.uptime != null) bits.push(`up ${Math.floor(r.uptime / 86400)} day(s)`);
  if (h.ssh) bits.push(`listening on ${h.ssh.listening.join(', ') || 'no port'}${h.ssh.process ? '' : ', no sshd process'}`);
  return [sfNode('p', { class: 'small' }, 'Read ', timeEl(h.at), bits.length ? ` · ${bits.join(' · ')}` : ''),
    ...(h.problems || []).map((p) => sfNode('p', { class: 'st-failed small' }, p))];
}

function agentShares(s) {
  const rows = (s.clients || []).map((c) => [c.protocol, c.client, c.share || '', timeEl(c.first_seen)]);
  return [sfNode('p', { class: 'small' }, 'Read ', timeEl(s.at)), rows.length ? agentTable(['Protocol', 'Client', 'Share', 'First seen'], rows) : sfNode('p', { class: 'muted small' }, 'No clients on the shares.')];
}

function agentRecords(host) {
  const panel = sfNode('div', { class: 'stack' });
  const refresh = button('Load recent records', async () => {
    try {
      const data = await getJSON(`/api/agents/${encodeURIComponent(host)}/records?limit=30`);
      const section = (title, ...kids) => [sfNode('h4', {}, title), ...kids];
      const kids = [sfNode('p', { class: 'muted small' }, `Everything below is ${data.label}: the host's claim, not a measurement.`)];
      if (data.peer) kids.push(agentPeerLine(data.peer));
      if (data.health) kids.push(...section('Health', ...agentHealth(data.health)));
      if (data.shares) kids.push(...section('Share clients', ...agentShares(data.shares)));
      if ((data.disks || []).length) kids.push(...section('Disks', agentDisks(data.disks)));
      const watching = (data.files_state || {}).watching;
      if (watching) kids.push(...section('Files plugin', ...agentWatching(watching)));
      if ((data.files || []).length) kids.push(...section('Recent file events', agentFiles(data.files)));
      if (data.inventory) {
        kids.push(...section('Inventory', sfNode('p', { class: 'small' }, 'Sent ', timeEl(data.inventory.received_at),
          ` · ${(data.inventory.sections || []).length} section(s): ${(data.inventory.sections || []).join(', ')}`,
          (data.inventory.compared || {}).differs ? ` · differs from the SSH scan: ${data.inventory.compared.differs.join('; ')}` : '')));
      }
      if ((data.console_grants || []).length) kids.push(...section('Console sessions', agentGrants(data.console_grants)));
      const actions = (data.actions || []).map((action) => sfNode('li', {},
        timeEl(action.at), ` · ${action.action} · ${action.outcome}`, action.target ? ` · ${action.target}` : '', action.detail ? ` · ${action.detail}` : ''));
      if (actions.length) kids.push(...section('Recent actions', sfNode('ul', {}, ...actions)));
      const records = (data.records || []).map((record) => sfNode('details', {},
        sfNode('summary', {}, `${record.plugin} · ${record.kind} · `, timeEl(record.received_at)),
        sfNode('pre', {}, JSON.stringify(record.body, null, 2))));
      kids.push(...section('Readings waiting to be taken', ...(records.length ? records : [sfNode('p', {}, 'No records received.')])));
      panel.replaceChildren(...kids);
    } catch (err) { panel.replaceChildren(sfNode('p', { class: 'st-failed' }, err.message)); }
  }, 'btn ghost sm');
  return sfNode('details', { class: 'stack' }, sfNode('summary', {}, 'Agent records'), refresh, panel);
}

async function loadAgents() {
  const box = document.getElementById('agentbox');
  if (!box) return;
  let d;
  try { d = await getJSON('/api/agents'); } catch (err) { box.replaceChildren(sfNode('p', { class: 'muted' }, err.message)); box.hidden = false; return; }
  const all = d.agents || [];
  const enrolled = all.filter((a) => a.state && a.state !== 'off');
  const offHosts = all.filter((a) => !a.state || a.state === 'off');
  const kids = [sfNode('h3', {}, 'Agents'),
    sfNode('p', { class: 'muted small' }, 'The agent is an extra, switched on one host at a time: readings as they happen. Built, not lab-tested. See docs/agent.md.')];
  if (can('keys.manage')) kids.push(agentMonitoringForm());
  if (!enrolled.length) kids.push(sfNode('p', { class: 'muted' }, 'No host runs the agent.'));
  for (const a of enrolled) {
    kids.push(agentLine(a, (d.old_tunnels || {})[a.host], (d.batch_signatures || {})[a.host]));
    const ops = agentLifecycle(a);
    if (ops) kids.push(ops);
    if (can('hosts.view')) kids.push(agentRecords(a.host));
    const enrolledNow = a.state === 'running' || a.state === 'stopped';
    if (a.mode === 'monitoring' && can('keys.manage')) {
      if (!enrolledNow) kids.push(agentMonitoringSetup(a.host));
      else if (a.fingerprint) kids.push(agentMonitoringSetup(a.host, true, a.setup_again || !a.mldsa_key));
    }
    // a stopped agent with no manifest in place (its first apply failed, or Set up again set one aside or found none) starts with
    // nothing to run, so its line names one step, saving its Plugins: an apply makes its container again and starts it. One with a
    // manifest in force is started first, as before, so that saving its plugins never starts it as a side effect
    const bare = a.state === 'stopped' && !a.manifest_sha;
    // a manifest set aside: the agent runs none of its plugins, and the ones ticked are those it ran before, to save as they are
    const aside = a.manifest_aside && !a.manifest_sha ? a.manifest_aside : null;
    if ((a.state === 'running' || bare) && can('keys.manage') && (d.plugins || []).length) {
      const det = sfNode('details', { open: bare || !!aside }, sfNode('summary', {}, 'Plugins'),
        bare ? sfNode('p', { class: 'muted small' }, 'The agent is stopped: saving them puts a manifest in place and starts it.') : null,
        aside ? sfNode('p', { class: 'muted small' }, (a.plugins || []).length
          ? `Ticked: the plugins this controller last applied there (${a.plugins.join(', ')}). Its manifest was set aside, so it runs none of them until these are saved.`
          : 'Its manifest was set aside, so it runs nothing until these are saved.') : null,
        agentPluginsForm(a.host, d.plugins, aside ? [] : a.plugins || [], a.plugins || []));
      kids.push(det);
    }
  }
  if (offHosts.length && can('keys.manage')) {
    kids.push(sfNode('details', { class: 'stack' }, sfNode('summary', {}, `SSH hosts with agent off (${offHosts.length})`),
      sfNode('ul', { class: 'list' }, ...offHosts.map((a) => sfNode('li', { class: 'row wrap' },
        sfNode('b', {}, a.host), sfNode('span', { class: 'muted small' }, 'off'),
        button('Switch on', () => agentSwitch(a.host, true), 'btn ghost sm'))))));
  }
  if (!(d.plugins || []).length) kids.push(sfNode('p', { class: 'muted small' }, 'This server offers no signed plugins: the release key\'s holder signs them (agent/plugins.sh sign).'));
  box.replaceChildren(...kids);
  box.hidden = false;
}
