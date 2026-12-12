'use strict';
/* The signed deploy-access form shared by Admin Connections and Deploy. */

function deployAccessActions(access, openForm) {
  const actions = [];
  if (access.state !== 'ready' && (can('access.manage') || can('deploy.setup'))) {
    actions.push({ label: access.state === 'failed' ? 'Retry setup…' : 'Set up access…', run: () => openForm(access.host, false) });
  }
  if ((access.state === 'ready' || access.state === 'failed') && can('access.manage')) {
    actions.push({ label: 'Remove access…', run: () => openForm(access.host, true), danger: true });
  }
  return actions;
}

function deployAccessForm(host, remove, refresh, close) {
  const pw = el('input', { type: 'password', autocomplete: 'off', placeholder: 'sudo password', 'aria-label': 'sudo password' });
  const admin = el('input', { type: 'text', autocomplete: 'off', placeholder: 'admin user (optional)', 'aria-label': 'Admin user' });
  const msg = el('p', { class: 'muted small', hidden: true });
  const warn = el('p', { class: 'st-warn small', hidden: true });

  const title = remove ? `Remove deploy access from ${host}` : `Set up deploy access on ${host}`;
  const intro = remove
    ? 'Removes the storageforge-deploy user, its sudoers rule and the runner. Jobs installed on this host keep running on their timers, but a job or snapshot send that logs in to this host from another one uses that user and stops: move or remove those first. Needs root once: password is never stored.'
    : 'Creates the storageforge-deploy user, whose SSH key can only start a runner that checks the controller\'s signature, and installs that runner. Needs root once: password is never stored. Leave admin user empty to use scan user\'s sudo.';

  const submitBtn = el('button', { type: 'submit', class: remove ? 'btn danger sm' : 'btn pri sm' }, remove ? 'Remove access' : 'Set up');
  const rowInputs = el('div', { class: 'row wrap' }, pw, admin, submitBtn);

  const formKids = [
    el('div', { class: 'row' }, el('b', {}, title), button('Cancel', () => { pw.value = ''; form.remove(); close?.(); }, 'btn ghost sm')),
    text('p', intro, 'muted small'),
    rowInputs
  ];

  if (!remove && can('deploy.setup')) {
    formKids.push(
      el('div', { class: 'row wrap' }, text('span', 'Or run it yourself as root:', 'muted small'),
        button('Download the setup script', () => download('/api/deploy/setup-script', 'storageforge-deploy-setup.sh', {}), 'btn ghost sm'),
        button('I ran it: test', async () => {
          msg.hidden = false; msg.textContent = 'Testing a signed run…';
          try {
            const r = await (await postJSON('/api/deploy/adopt', { host })).json();
            msg.textContent = r.output;
            msg.className = r.state === 'ready' ? 'st-ok small' : 'st-failed small';
            refresh();
          } catch (err) { msg.textContent = err.message; msg.className = 'st-failed small'; }
        }, 'btn ghost sm'))
    );
  }
  formKids.push(msg, warn);

  const form = el('form', { class: 'card stack' }, ...formKids);
  rowInputs.hidden = !can('access.manage');
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!can('access.manage')) return;
    warn.hidden = true;
    msg.hidden = false; msg.className = 'muted small'; msg.textContent = remove ? 'Removing access…' : 'Setting up…';
    const password = pw.value;
    pw.value = '';
    submitBtn.disabled = true;
    try {
      const r = await (await postJSON('/api/deploy/access', { host, password, admin_user: admin.value.trim() || null, remove })).json();
      msg.className = (r.state === 'ready' || r.state === 'removed') ? 'st-ok small' : 'st-failed small';
      msg.textContent = r.output || `Deploy access ${r.state}`;
      warn.textContent = r.warning || ''; warn.hidden = !r.warning;
      refresh();
    } catch (err) { msg.className = 'st-failed small'; msg.textContent = err.message; }
    finally { submitBtn.disabled = false; }
  });

  return { form, password: pw };
}
