'use strict';
/* Keys → Secrets for plan steps (secretstore.py): make a secret, see it once, list them by name, rotate and remove. The server never sends
   a value again after the answer that made or rotated it, so this page keeps none: the box that shows it is emptied when it is hidden or
   the list is loaded again. */

const vsecMsg = (msg, ok) => { const m = $('#secretmsg'); m.hidden = false; m.className = ok ? 'st-ok' : 'st-failed'; m.replaceChildren(msg); };
const vsecDo = async (fn) => { try { await fn(); } catch (err) { vsecMsg(err.message, false); } };

function vsecShowOnce(name, value, what) {
  const box = $('#secretonce');
  const code = text('code', value, 'pub');
  const hide = () => { box.replaceChildren(); box.hidden = true; };
  box.hidden = false;
  box.replaceChildren(
    text('p', `${what} ${name}. It is shown this once: copy it now. StorageForge will not show it again, here or anywhere.`),
    code,
    button('Copy', async (ev) => {
      try { await navigator.clipboard.writeText(value); ev.target.textContent = 'Copied'; }
      catch { getSelection().selectAllChildren(code); }
    }, 'btn ghost sm'),
    button('Hide it', hide, 'btn ghost sm'));
}

function vsecRow(s, manage, apply) {
  const li = document.createElement('li');
  const made = s.origin === 'generated' ? `${s.kind}, ${s.length} characters` : s.kind === 'lines' ? 'given by a person, several lines' : 'given by a person';
  const policy = s.policy ? [s.policy.steps.length ? `steps ${s.policy.steps.join(', ')}` : '', s.policy.hosts.length ? `hosts ${s.policy.hosts.join(', ')}` : '',
    s.policy.platforms.length ? `platforms ${s.policy.platforms.join(', ')}` : '', s.policy.sensitive ? 'step-up to release' : ''].filter(Boolean).join(' · ') : 'any named step or host';
  const went = s.delivered.length ? s.delivered.map((d) => d.host).join(', ') : 'not delivered yet';
  li.append(text('span', s.name), text('span', `${made} · made `, 'm'), timeEl(s.created_at),
    ...(s.value_rotated_at ? [text('span', ' · rotated ', 'm'), timeEl(s.value_rotated_at)] : []),
    text('span', ` · for ${policy} · on ${went}`, 'm'));
  if (manage && apply) li.append(button('Rotate', () => vsecDo(async () => {
    const plan = await getJSON(`/api/keys/secrets/${encodeURIComponent(s.name)}/rotate`);
    if (plan.blocked.length) { vsecMsg(`Not rotated: ${plan.blocked.join('; ')}`, false); return; }
    const hostNote = (h) => h.how === 'run' ? ': released at each run' : h.sends === false ? ': holds only a hash, nothing is sent' : '';
    let payload = {};
    if (s.origin === 'generated') {
      if (!(await confirmDialog({ title: `Rotate ${s.name}?`, confirm: 'Rotate',
        body: `A new value (${plan.note}) goes to each host below into a file beside the old one. Only when every host has it does the vault switch and each host move it over the old one; if one does not take it, nothing changes anywhere.\n\nA service that read the old value keeps using it until it reads the file again.`,
        items: plan.hosts.length ? plan.hosts.map((h) => `${h.host} (${h.how}${h.step ? `, step ${h.step}` : ''})${hostNote(h)}`) : ['No host yet: only the vault changes.'] }))) return;
    } else {
      // a textarea, since an <input> drops the line breaks of rclone config lines pasted into it; "several lines" is sent as said
      const form = await formDialog({ title: `Rotate given secret ${s.name}?`, confirm: 'Rotate',
        body: `Provide the new value for ${s.name}. Hosts: ${plan.hosts.length ? plan.hosts.map((h) => h.host).join(', ') : 'none yet (vault only)'}.`,
        fields: [{ name: 'value', label: 'New secret value', multiline: true, rows: s.kind === 'lines' ? 6 : 2, required: true },
          { name: 'lines', label: 'The value has several lines (up to 32 lines and 4096 bytes)', type: 'checkbox', value: s.kind === 'lines' }] });
      if (form === null) return;
      payload = { value: form.value, lines: form.lines };
    }
    const got = await (await postJSON(`/api/keys/secrets/${encodeURIComponent(s.name)}/rotate`, payload)).json();     // a 409 throws, with why
    payload.value = '';
    vsecMsg(got.why ? `Rotated. ${got.why}` : `Rotated on ${got.results.length} host${got.results.length === 1 ? '' : 's'}.`, !got.why);
    if (got.value) vsecShowOnce(s.name, got.value, 'The new value of');
    loadSecrets(false);
  }), 'btn ghost sm'));
  if (manage && apply) li.append(button('Send to host…', () => vsecDo(async () => {
    const form = await formDialog({ title: `Send ${s.name} to a host?`, confirm: 'Send',
      body: `Writes it to /run/storageforge/secrets/${s.name} on the host (mode 600, in memory: gone at reboot), for a script you run there yourself. A plan applied from StorageForge brings it by itself.\n\nA signed run with the host's deploy key, so the host must be set up for deploys. Its policy must allow that host and step.`,
      fields: [
        { name: 'host', label: 'Host', required: true, placeholder: 'nas-01', value: s.policy && s.policy.hosts.length === 1 ? s.policy.hosts[0] : '' },
        { name: 'step', label: 'The step that will read it there (blank = send-secret)', placeholder: 'secret-file',
          value: s.policy && s.policy.steps.length === 1 ? s.policy.steps[0] : '' },
      ] });
    if (form === null) return;
    const r = await (await postJSON(`/api/keys/secrets/${encodeURIComponent(s.name)}/send`, { host: form.host, ...(form.step ? { step: form.step } : {}) })).json();
    vsecMsg(`${s.name} is in /run/storageforge/secrets on ${r.host} (deploy run ${r.run_id}).`, true);
    loadSecrets(false);
  }), 'btn ghost sm'));
  if (manage) li.append(button('Policy…', () => vsecDo(async () => {
    const p = s.policy || { steps: [], hosts: [], platforms: [], sensitive: false };
    const form = await formDialog({ title: `What may ${s.name} be released for?`, confirm: 'Save policy',
      body: 'Names separated by spaces. Leave all three empty and the box unticked to take the policy off: it is then released for any named step or host.\n\nThe value is released once, under the policy it has now, and sealed again under the new one.',
      fields: [
        { name: 'steps', label: 'Only for these steps', value: p.steps.join(' '), placeholder: 'tailscale secret-file' },
        { name: 'hosts', label: 'Only for these hosts', value: p.hosts.join(' '), placeholder: 'nas-01 web-02' },
        { name: 'platforms', label: 'Only for these platforms', value: p.platforms.join(' '), placeholder: 'pve-main' },
        { name: 'sensitive', label: 'With the key enclave, each release takes a step-up', type: 'checkbox', value: !!p.sensitive },
      ] });
    if (form === null) return;
    const none = !form.steps && !form.hosts && !form.platforms && !form.sensitive;
    const r = await (await api(`/api/keys/secrets/${encodeURIComponent(s.name)}/policy`, jsonOpts('PUT', none ? { none: true } : form))).json();
    vsecMsg(r.secret.policy ? `${s.name} is now released only as its policy says.` : `${s.name} has no policy now: it is released for any named step or host.`, true);
    loadSecrets(false);
  }), 'btn ghost sm'));
  if (manage) li.append(button('Remove', () => vsecDo(async () => {
    if (!(await confirmDialog({ title: `Remove ${s.name}?`, confirm: 'Remove', danger: true, typed: s.name,
      body: 'It is deleted from the vault, and a plan step that names it can no longer get it. Copies on hosts are in memory and go at their next reboot.' }))) return;
    await api(`/api/keys/secrets/${encodeURIComponent(s.name)}`, { method: 'DELETE' });
    vsecMsg(`Removed ${s.name}.`, true);
    loadSecrets();
  }), 'btn ghost sm danger'));
  return li;
}

function vsecForm(kinds) {
  const name = sfNode('input', { id: 'secname', required: true, maxlength: 64, pattern: '[A-Za-z0-9][A-Za-z0-9._-]{0,63}', autocomplete: 'off', spellcheck: false, placeholder: 'grafana-admin' });
  const kind = sfNode('select', { id: 'seckind' }, kinds.map((k) => sfNode('option', { value: k.kind }, `${k.kind}: ${k.made_of}`)));
  const length = sfNode('input', { id: 'seclength', type: 'number', inputmode: 'numeric' });
  const setLength = () => { const k = kinds.find((x) => x.kind === kind.value); length.min = k.min; length.max = k.max; length.value = k.length; length.disabled = k.min === k.max; };
  kind.addEventListener('change', setLength);
  setLength();
  const steps = sfNode('input', { id: 'secsteps', placeholder: 'tailscale netbird', autocomplete: 'off' });
  const hosts = sfNode('input', { id: 'sechosts', placeholder: 'nas-01 web-02', autocomplete: 'off' });
  const platforms = sfNode('input', { id: 'secplatforms', placeholder: 'pve-main truenas-01', autocomplete: 'off' });
  const sensitive = sfNode('input', { id: 'secsensitive', type: 'checkbox' });
  const field = (label, input, hint) => sfNode('label', { class: 'sf-field' }, sfNode('span', {}, label), input, hint ? sfNode('small', {}, hint) : null);
  const given = sfNode('textarea', { id: 'secvalue', rows: 2, class: 'mono', placeholder: 'Leave empty to generate automatically, or paste a secret value (supports multi-line rclone/SMB creds)', autocomplete: 'off', spellcheck: false });
  const form = sfNode('form', { class: 'stack' },
    field('Name', name), field('Kind (when generating)', kind), field('Length', length),
    field('Or supply your own value (optional)', given, 'Stored sealed in the vault; never shown again.'),
    field('Only for these steps', steps, 'Step kinds, separated by spaces. Empty: any step.'),
    field('Only for these hosts', hosts, 'Empty: any host.'),
    field('Only for these platforms', platforms, 'Connected platform names, separated by spaces. Empty: any platform.'),
    sfNode('label', { class: 'check' }, sensitive, ' With the key enclave, each release takes a step-up'),
    sfNode('div', { class: 'row end' }, sfNode('button', { class: 'btn pri', type: 'submit' }, 'Save secret')));
  form.addEventListener('submit', (ev) => { ev.preventDefault(); vsecDo(async () => {
    const val = given.value.trim();
    given.value = '';
    const r = await (await postJSON('/api/keys/secrets', { name: name.value.trim(), kind: kind.value, length: length.disabled ? null : Number(length.value),
      ...(val ? { value: val } : {}),
      steps: steps.value, hosts: hosts.value, platforms: platforms.value, sensitive: sensitive.checked })).json();
    if (r.value) vsecShowOnce(r.secret.name, r.value, 'Made');
    vsecMsg(`${r.secret.name} is in the vault. A plan step that names it gets it on the host when the plan is applied.`, true);
    form.reset(); setLength();
    loadSecrets(false);
  }); });
  return sfNode('details', {}, sfNode('summary', {}, 'Make or store a secret'), form);
}

async function loadSecrets(clearShown = true) {
  const box = $('#secretbox');
  if (!box) return;
  if (clearShown) { const once = $('#secretonce'); once.replaceChildren(); once.hidden = true; }
  try {
    const d = await getJSON('/api/keys/secrets');
    const manage = can('keys.manage');
    const list = document.createElement('ol'); list.className = 'list';
    list.replaceChildren(...d.secrets.map((s) => vsecRow(s, manage, can('deploy.apply'))));
    if (!d.secrets.length) list.replaceChildren(text('li', 'No secrets yet.', 'muted'));
    box.replaceChildren(
      text('p', d.enclave ? 'Sealed inside the key enclave, which releases one only for a host and step its policy names, and writes each release into the audit log.'
        : 'Sealed in the vault. With the key enclave configured they are sealed inside it instead.', 'muted'),
      list, manage ? vsecForm(d.kinds) : '');
  } catch (err) { box.replaceChildren(text('p', err.message, 'muted')); }
}
