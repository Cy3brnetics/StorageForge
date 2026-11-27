'use strict';
/* Cloud-init templates on the Workloads page (design 2026-11-26-cloud-init-templates, CT-11). ciOpen() is the toolbar's dialog: the list of
   templates, Login only first, and an editor of plain fields with a preview of the rendered files beside it. ciStepPanel() is the wizard's
   First boot page of a VM step: the template, its version and its parameters, a folded preview, and Make a template from this VM.

   Everything goes through /api/cloudinit (routes_cloudinit.py). The server checks a template when it is saved and when it is previewed, and
   its check is the one that counts: the editor only builds the body. Rendered files are template text, which is untrusted, so they are put
   in a <pre> with textContent and never parsed as HTML; a slot (a value made on the host at deploy) is shown as what it stands for, never a
   value. A user's password and a file's secret contents are chosen by their vault secret's name, from the secret store's listing, which holds
   no value; no box here ever takes a secret's value. The preview asks once after a short pause in typing; nothing polls. Loaded after workloadwiz.js (wwDialog's styles, el, text,
   button from ui.js). */

const CI = { data: null, keys: null, secrets: null, seq: 0 };
const CI_FOR = { 'vm-create': 'libvirt', 'os-install': 'OS install', incus: 'Incus', 'tf-libvirt': 'Terraform', 'pve-snippet': 'Proxmox VE (snippets)',
  'pve-native': 'Proxmox VE (no snippets)', xo: 'Xen Orchestra', truenas: 'TrueNAS' };
const CI_MAKE_FROM = ['vm-create', 'pve-vm', 'os-install'];      // the steps POST /api/cloudinit/from-step makes a template from: an incus step says nothing beyond its template
const CI_STEP_TARGET = { 'vm-create': 'vm-create', 'pve-vm': 'pve-snippet', 'xo-vm': 'xo' };       // the target a VM step's preview renders for; each item that delivers a template adds its own
const CI_SLOT = {
  randhash: () => 'a password nobody knows, made on the host',
  stamp: () => 'the time of the run, on the host',
  'os-hostkeys': () => "the host's own SSH host keys, read on the host",
  'os-mounts': () => "the host's data mounts, read on the host",
  'os-mounts-more': () => "the host's data mounts, read on the host",
  'os-network': () => "the host's network, read on the host",
  pwhash: (a) => `vault secret ${a}, hashed at deploy`,
  b64: (a) => `vault secret ${a}`,
};
const CI_FILES = ['user-data', 'meta-data', 'network-config', 'vendor-data'];
const CI_EXTRA_HELP = 'Further cloud-config keys, for what the fields above do not cover. Refused here: the keys a field above owns (users, packages, write_files, '
  + 'runcmd and the rest: put them in their field, so the preview and the comparison of versions show them), keys that replace StorageForge\'s login or its '
  + 'key (disable_root, ssh_pwauth, chpasswd), keys that call out or back (phone_home, reporting), passwords and tokens, where cloud-init reads from '
  + '(datasource), and configuration management that pulls from a server (ansible, puppet, chef, salt_minion). The server\'s check is the one that counts.';

async function ciData(force = false) {
  if (!CI.data || force) CI.data = await getJSON('/api/cloudinit/templates');
  return CI.data;
}
async function ciVaultKeys() {          // the vault's key names for the key boxes; without keys.view they are typed by hand
  if (CI.keys === null) { try { CI.keys = ((await getJSON('/api/keys')).keys || []).map((k) => k.name); } catch { CI.keys = []; } }
  return CI.keys;
}

async function ciVaultSecrets(force = false) {      // the vault's step secret names, never a value; null without keys.view, when they are typed by hand
  if (CI.secrets === null || force) {
    try { CI.secrets = ((await getJSON('/api/keys/secrets')).secrets || []).map((x) => x.name); } catch { CI.secrets = false; }
  }
  return CI.secrets || null;
}
const CI_SECRET_STAYS = 'It stays in the VM\'s cloud-init files, which only root reads. The vault releases it at deploy for each host and step its policy names: '
  + 'give the secret a policy that names the hosts.';

/* a rendered file as a person reads it: each slot as what it stands for */
function ciSlots(s) {
  return String(s).replace(/@@SF:([a-z0-9-]{1,32})(?::([A-Za-z0-9_.-]{1,64}))?@@/g, (m, k, a) => `<${CI_SLOT[k] ? CI_SLOT[k](a || '') : `made on the host (${k})`}>`);
}
/* a step's cloudinit_values: NAME=VALUE pairs joined by &, each value percent-encoded with only A-Z a-z 0-9 _ . ~ - left as they are */
const ciPct = (v) => encodeURIComponent(v).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
const ciEncodeValues = (values) => Object.entries(values).filter(([, v]) => v !== '' && v != null).map(([k, v]) => `${k}=${ciPct(v)}`).join('&');
function ciDecodeValues(s) {
  const out = {};
  for (const pair of String(s || '').split('&')) {
    const i = pair.indexOf('=');
    if (i < 1) continue;
    try { out[pair.slice(0, i)] = decodeURIComponent(pair.slice(i + 1)); } catch { /* not percent-encoded: left out */ }
  }
  return out;
}
/* a pasted line as words, the way a shell would split it with its quotes, so a person can see the boxes before saving */
function ciSplitWords(line) {
  const out = [];
  let cur = '', q = '', any = false;
  for (const ch of String(line)) {
    if (q) { if (ch === q) q = ''; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { q = ch; any = true; continue; }
    if (/\s/.test(ch)) { if (cur || any) out.push(cur); cur = ''; any = false; continue; }
    cur += ch;
  }
  if (cur || any) out.push(cur);
  return out;
}
const ciField = /^([A-Za-z0-9][A-Za-z0-9._-]{0,63})(?:@([1-9]\d{0,5})(?::[0-9a-f]{64})?)?$/;
const ciDay = (t) => fmtDate(t) || '?';      // the kernel's day, in local time
const ciPlural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const ciBlank = () => ({ note: '', hostname: '{name}', users: [], packages: [], package_update: true, package_upgrade: false, timezone: '', locale: '', ntp_servers: [],
  write_files: [], runcmd: [], bootcmd: [], mounts: [], swap: null, growpart: true, network: { mode: 'image', interfaces: [] },
  power_state: { mode: 'none', delay: 0, message: '' }, params: [], extra: '' });

function ciDialog(label) {
  const box = el('div', { class: 'stack wlwiz-body' });
  const dlg = el('dialog', { class: 'sf-dialog wlwiz ciwiz', 'aria-label': label }, box);
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  return { box, dlg, close: () => dlg.close() };
}

/* ── the preview ──────────────────────────────────────────────────── */
/* o: source() -> {name, version?} | {template}; target (with targets, a For selector); vm() -> the step's values; values() -> parameter values,
   or params() -> the template's parameters, to try values in boxes of its own; onProblems(list) gets the server's refusals */
function ciPreview(o) {
  const P = { tab: 'user-data', res: null, err: '', problems: [], timer: 0, n: 0, tries: {}, tryKey: '' };
  const forSel = o.targets ? el('select', { 'aria-label': 'Preview for', class: 'ci-for' }, ...o.targets.map((t) => new Option(CI_FOR[t] || t, t))) : null;
  if (forSel) { forSel.value = o.target; forSel.addEventListener('change', () => run()); }
  const status = el('span', { class: 'muted small', role: 'status' });
  const tryBox = el('div', { class: 'ci-try' });
  const tabs = el('div', { class: 'seg', role: 'tablist', 'aria-label': 'Rendered files' });
  const pre = el('pre', { class: 'ci-pre mono', tabindex: 0 });
  const items = el('ul', { class: 'wl-check ci-items' });
  const node = el('div', { class: 'stack ci-preview' },
    el('div', { class: 'row' }, text('h3', 'Preview'), forSel ? el('label', { class: 'field' }, el('span', {}, 'For'), forSel) : text('span', `for ${CI_FOR[o.target] || o.target}`, 'muted small'), status),
    tryBox, tabs, pre, items);
  function drawTry() {
    const ps = o.params ? o.params() : [];
    const key = ps.map((p) => `${p.name}:${p.kind}:${(p.options || []).join('|')}`).join(',');
    if (key === P.tryKey) return;
    P.tryKey = key;
    tryBox.replaceChildren(...(ps.length ? [text('p', 'Try values for its parameters:', 'muted small')] : []), ...ps.filter((p) => p.name).map((p) => {
      const input = p.kind === 'choice' ? el('select', {}, new Option(p.default ? `${p.default} (default)` : '(none)', ''), ...(p.options || []).map((x) => new Option(x, x)))
        : el('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, placeholder: p.default || '' });
      input.value = P.tries[p.name] || '';
      input.addEventListener('input', () => { P.tries[p.name] = input.value; refresh(); });
      input.addEventListener('change', () => { P.tries[p.name] = input.value; refresh(); });
      return el('label', { class: 'field col' }, el('span', {}, p.label || p.name), input);
    }));
  }
  function draw() {
    const r = P.res;
    const files = r ? r.files : {};
    const names = [...CI_FILES, ...(r && r.qm ? ['qm options'] : [])];
    if (!names.includes(P.tab)) P.tab = 'user-data';
    tabs.replaceChildren(...names.map((n) => {
      const unused = n === 'vendor-data';
      const b = button(n, () => { P.tab = n; draw(); }, '');
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', String(P.tab === n));
      b.setAttribute('aria-pressed', String(P.tab === n));
      b.dataset.file = n;
      if (unused) { b.disabled = true; b.title = 'not used: StorageForge leaves vendor-data empty, and merges its own additions into user-data'; }
      return b;
    }));
    if (P.err) pre.textContent = '';
    else if (!r) pre.textContent = '…';
    else if (P.tab === 'qm options') pre.textContent = [...(r.qm.set || []), ...((r.qm.left_out || []).length ? ['', `Not carried: ${r.qm.left_out.join(', ')}`] : [])].join(' ');
    else pre.textContent = files[P.tab] == null ? `(no ${P.tab}: ${P.tab === 'network-config' ? 'the network is left to the image' : 'nothing to write'})` : ciSlots(files[P.tab]);
    const list = P.err ? [{ level: 'crit', text: P.err }, ...P.problems.slice(1).map((t) => ({ level: 'crit', text: t }))] : (r ? r.items : []);
    items.replaceChildren(...list.map((x) => text('li', x.text, `lv-${x.level}`)));
    status.textContent = P.err ? 'refused' : r ? (r.template ? `${r.template}${r.version ? ` v${r.version}` : ''}` : 'unsaved') : 'rendering…';
  }
  async function run() {
    clearTimeout(P.timer);
    const n = ++P.n;
    drawTry();
    const src = o.source();
    const values = o.values ? o.values() : Object.fromEntries(Object.entries(P.tries).filter(([, v]) => v !== ''));
    try {
      const r = await (await postJSON('/api/cloudinit/render', { ...src, target: forSel ? forSel.value : o.target, values, vm: o.vm ? o.vm() : {} })).json();
      if (n !== P.n) return;
      P.res = r; P.err = ''; P.problems = [];
    } catch (err) {
      if (n !== P.n) return;
      P.res = null; P.err = err.message; P.problems = (err.body && err.body.problems) || [];
    }
    draw();
    if (o.onProblems) o.onProblems(P.problems.length ? P.problems : P.err ? [P.err] : []);
  }
  const refresh = () => { clearTimeout(P.timer); P.timer = setTimeout(run, 400); };
  draw();
  return { node, refresh, now: run };
}

/* ── the editor ───────────────────────────────────────────────────── */
/* opts: name (empty: asked), body, detail (GET /api/cloudinit/templates/<name>, for an existing one), data (the list's JSON), onSaved(res), onBack */
function ciEditor(box, opts) {
  const data = opts.data;
  const editable = can('cloudinit.edit');
  const B = { ...ciBlank(), ...JSON.parse(JSON.stringify(opts.body || {})) };
  if (!B.network) B.network = { mode: 'image', interfaces: [] };
  if (!B.power_state) B.power_state = { mode: 'none', delay: 0, message: '' };
  delete B.schema;
  const E = { detail: opts.detail || null, dirty: false, extraProblems: [], sums: [], uid: ++CI.seq, secretsStale: false, redrawSecrets: [], picked: new WeakSet() };   // picked: the files whose contents come from the vault, before a secret is chosen
  const sums = E.sums;
  let preview = null;
  const changed = () => { E.dirty = true; sums.forEach((f) => f()); if (preview) preview.refresh(); };
  const set = (o, k) => (v) => { o[k] = v; };
  const input = (label, get, put, attrs = {}) => {
    const i = el('input', { type: 'text', autocomplete: 'off', spellcheck: false, ...attrs });
    i.value = get() ?? '';
    i.addEventListener('input', () => { put(i.value); changed(); });
    return el('label', { class: 'field col' }, el('span', {}, label), i);
  };
  const words = (label, get, put, attrs = {}) => input(label, () => get().join(', '), (v) => put(v.split(/[\s,]+/).filter(Boolean)), attrs);
  const tick = (label, get, put) => {
    const i = el('input', { type: 'checkbox' }); i.checked = !!get();
    i.addEventListener('change', () => { put(i.checked); changed(); });
    return el('label', { class: 'check' }, i, label);
  };
  const pick = (label, options, get, put) => {
    const s = el('select', {}, ...options.map(([v, l]) => new Option(l, v)));
    s.value = get() ?? options[0][0];
    s.addEventListener('change', () => { put(s.value); changed(); });
    return el('label', { class: 'field col' }, el('span', {}, label), s);
  };
  const radios = (label, options, get, put, after = () => {}) => {
    const name = `ci-r-${E.uid}-${++CI.seq}`;
    return el('div', { class: 'field col', role: 'radiogroup', 'aria-label': label }, el('span', {}, label), el('div', { class: 'row' }, ...options.map(([v, l]) => {
      const r = el('input', { type: 'radio', name, value: v, checked: (get() || options[0][0]) === v });
      r.addEventListener('change', () => { if (r.checked) { put(v); changed(); after(); } });
      return el('label', { class: 'check' }, r, l);
    })));
  };
  /* a vault secret by name: a list of the vault's names (an empty choice first), or, without keys.view, a box for the name. Never a value. */
  const secretPick = (label, get, put, empty, after = () => {}) => {
    const cur = get() || '';
    const names = CI.secrets || null;
    let ctl;
    if (names) {
      ctl = el('select', { 'aria-label': label, class: 'mono ci-secret' }, new Option(empty, ''), ...names.map((n) => new Option(n, n)),
        ...(cur && !names.includes(cur) ? [new Option(`${cur} (not in the vault)`, cur)] : []));
      ctl.value = cur;
      ctl.addEventListener('change', () => { put(ctl.value); changed(); after(); });
    } else {
      ctl = el('input', { type: 'text', class: 'mono ci-secret', autocomplete: 'off', spellcheck: false, maxLength: 64, 'aria-label': label, placeholder: 'a vault secret name' });
      ctl.value = cur;
      ctl.addEventListener('input', () => { put(ctl.value.trim()); changed(); after(); });
    }
    const make = can('keys.manage') ? el('a', { href: '/admin#/secrets', target: '_blank', rel: 'noopener', class: 'small' }, '+ New secret in the vault…') : null;
    if (make) make.addEventListener('click', () => { E.secretsStale = true; });
    ctl.addEventListener('focus', async () => {          // back from making one in the other tab: read the names again, once
      if (!E.secretsStale) return;
      E.secretsStale = false;
      await ciVaultSecrets(true);
      E.redrawSecrets.forEach((f) => f());
    });
    return el('div', { class: 'field col' }, el('label', { class: 'field col' }, el('span', {}, label), ctl),
      names === null && CI.secrets === false ? text('span', 'Your account cannot list the vault\'s secrets (keys.view): type the secret\'s name.', 'muted small') : null, make);
  };
  const minus = (label, fn) => { const b = button('−', fn, 'btn ghost sm ci-minus'); b.title = label; b.setAttribute('aria-label', label); return b; };
  const sec = (title, sum, build, open = false) => {
    const s = el('span', { class: 'muted small ci-sum' });
    const body = el('div', { class: 'stack' });
    const d = el('details', { class: 'ci-sec', open, 'data-sec': title }, el('summary', {}, el('b', {}, title), ' ', s), body);
    const redraw = () => { body.replaceChildren(...build(redraw).filter(Boolean)); sums.forEach((f) => f()); };
    sums.push(() => { s.textContent = sum(); });
    if (title === 'Users' || title === 'Files') E.redrawSecrets.push(redraw);      // the sections with a secret chooser, drawn again once the names are read
    redraw();
    return d;
  };

  // the left column: the plain fields, folded, each summary line saying what is set
  const nameInput = opts.name && E.detail ? null : el('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, maxLength: 64, 'aria-label': 'Template name', placeholder: 'web-base' });
  if (nameInput) { nameInput.value = opts.name || ''; nameInput.addEventListener('input', () => drawFoot()); }
  const tname = () => (nameInput ? nameInput.value.trim() : opts.name);
  const userCard = (u, i, redraw) => {
    u.ssh_keys = u.ssh_keys || []; u.groups = u.groups || [];
    const warn = text('p', 'A key with sudo is root on every VM made from this template.', 'st-warn small');
    const showWarn = () => { warn.hidden = !(u.ssh_keys.length && u.sudo && u.sudo !== 'none'); need.hidden = !(u.sudo === 'password' && !u.password_secret); };
    const need = text('p', 'sudo with its password needs the user\'s password from the vault, below.', 'st-warn small');
    showWarn();
    const keys = u.ssh_keys.map((k, j) => {
      const vault = 'vault_key' in k;
      const kind = el('select', { 'aria-label': 'Key from' }, new Option('Vault key', 'vault'), new Option('Paste a public key', 'pubkey'));
      kind.value = vault ? 'vault' : 'pubkey';
      const box = el('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, 'aria-label': vault ? 'Vault key name' : 'Public key',
        placeholder: vault ? 'laptop' : 'ssh-ed25519 AAAA… you@laptop', list: vault ? `ci-vk-${E.uid}` : null });
      box.value = k.vault_key ?? k.pubkey ?? '';
      box.addEventListener('input', () => { u.ssh_keys[j] = { [vault ? 'vault_key' : 'pubkey']: box.value.trim() }; changed(); });
      kind.addEventListener('change', () => { u.ssh_keys[j] = { [kind.value === 'vault' ? 'vault_key' : 'pubkey']: '' }; changed(); redraw(); });
      return el('div', { class: 'row ci-keyrow' }, kind, box, minus('Remove this key', () => { u.ssh_keys.splice(j, 1); changed(); redraw(); }));
    });
    return el('div', { class: 'card stack ci-card', 'data-user': u.name || '' },
      el('div', { class: 'row' }, input('Name', () => u.name, (v) => { u.name = v.trim(); }, { class: 'mono', placeholder: 'deploy' }),
        input('Full name (optional)', () => u.gecos, set(u, 'gecos'))),
      pick('Shell', [['', "The image's own"], ['/bin/bash', '/bin/bash'], ['/bin/sh', '/bin/sh']], () => u.shell || '', set(u, 'shell')),
      words('Groups (optional)', () => u.groups, set(u, 'groups'), { class: 'mono', placeholder: 'adm, docker' }),
      radios('sudo', [['none', 'No sudo'], ['nopasswd', 'sudo without a password'], ['password', 'sudo with its password']], () => u.sudo, set(u, 'sudo'), showWarn),
      warn, need,
      secretPick('Password', () => u.password_secret, set(u, 'password_secret'), 'None', showWarn),
      text('p', `A password from the vault is hashed at deploy and only its hash leaves the controller. ${CI_SECRET_STAYS}`, 'muted small'),
      text('span', 'SSH keys', 'small'), ...keys,
      el('div', { class: 'row' }, button('+ Key', () => { u.ssh_keys.push({ vault_key: '' }); changed(); redraw(); }, 'btn ghost sm'),
        button('Remove this user', () => { B.users.splice(i, 1); changed(); redraw(); }, 'btn ghost sm')));
  };
  const fileCard = (f, i, redraw) => el('div', { class: 'card stack ci-card' },
    input('Path', () => f.path, (v) => { f.path = v.trim(); }, { class: 'mono', placeholder: '/etc/motd' }),
    el('div', { class: 'row' }, input('Owner', () => f.owner || 'root:root', (v) => { f.owner = v.trim(); }, { class: 'mono' }),
      input('Mode', () => f.mode || '0644', (v) => { f.mode = v.trim(); }, { class: 'mono', maxLength: 5 })),
    radios('Contents', [['text', 'Text, stored in the template'], ['secret', 'A vault secret']], () => (f.content_secret || E.picked.has(f) ? 'secret' : 'text'), (v) => {
      if (v === 'secret') { E.picked.add(f); f.content = ''; } else { E.picked.delete(f); f.content_secret = ''; }
    }, () => redraw()),
    ...(f.content_secret || E.picked.has(f) ? [
      secretPick('Contents from the vault', () => f.content_secret, set(f, 'content_secret'), '(choose a secret)'),
      text('p', `The file is the secret's value, one line, byte for byte, written with mode 0600 whatever the mode above. ${CI_SECRET_STAYS}`, 'muted small'),
    ] : [(() => {
      const t = el('textarea', { class: 'mono', rows: 4, spellcheck: false, 'aria-label': 'Contents' });
      t.value = f.content || '';
      t.addEventListener('input', () => { f.content = t.value; changed(); });
      return el('label', { class: 'field col' }, el('span', {}, 'Text'), t);
    })()]),
    el('div', { class: 'row' }, tick('Append to the file', () => f.append, set(f, 'append')), tick('Write it after the users are made', () => f.defer, set(f, 'defer')),
      button('Remove this file', () => { B.write_files.splice(i, 1); changed(); redraw(); }, 'btn ghost sm')));
  const commandList = (k, redraw) => {
    const rows = B[k].map((cmd, i) => el('div', { class: 'row ci-cmd', 'data-cmd': `${k}-${i}` },
      ...cmd.map((w, j) => {
        const b = el('input', { type: 'text', class: 'mono ci-word', autocomplete: 'off', spellcheck: false, 'aria-label': `Word ${j + 1}` });
        b.value = w;
        b.addEventListener('input', () => { cmd[j] = b.value; changed(); });
        return b;
      }),
      button('+', () => { cmd.push(''); changed(); redraw(); }, 'btn ghost sm'),
      minus('Remove the last word', () => { if (cmd.length > 1) cmd.pop(); else B[k].splice(i, 1); changed(); redraw(); }),
      button('Remove', () => { B[k].splice(i, 1); changed(); redraw(); }, 'btn ghost sm')));
    const line = el('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, 'aria-label': 'A line to split into words', placeholder: 'systemctl enable --now nginx' });
    const add = () => { const ws = ciSplitWords(line.value); if (!ws.length) return; B[k].push(ws); line.value = ''; changed(); redraw(); };
    line.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); add(); } });
    return [...rows, el('div', { class: 'row' }, line, button('Add as words', add, 'btn sm'), button('+ Empty command', () => { B[k].push(['']); changed(); redraw(); }, 'btn ghost sm'))];
  };
  const ifaceCard = (f, i, redraw) => el('div', { class: 'card stack ci-card' },
    input('Card (a name, a glob such as enp*, or a MAC)', () => f.match, (v) => { f.match = v.trim(); }, { class: 'mono', placeholder: 'en*' }),
    words('Addresses, with prefix', () => f.addresses, set(f, 'addresses'), { class: 'mono', placeholder: '10.0.4.21/24 or {address}' }),
    el('div', { class: 'row' }, input('IPv4 gateway', () => f.gateway4, (v) => { f.gateway4 = v.trim(); }, { class: 'mono' }),
      input('IPv6 gateway', () => f.gateway6, (v) => { f.gateway6 = v.trim(); }, { class: 'mono' })),
    el('div', { class: 'row' }, words('DNS servers', () => f.dns, set(f, 'dns'), { class: 'mono' }), words('Search domains', () => f.search, set(f, 'search'), { class: 'mono' })),
    button('Remove this card', () => { B.network.interfaces.splice(i, 1); changed(); redraw(); }, 'btn ghost sm'));
  const paramRow = (p, i, redraw) => el('div', { class: 'card stack ci-card' },
    el('div', { class: 'row' }, input('Name', () => p.name, (v) => { p.name = v.trim(); }, { class: 'mono', placeholder: 'address' }), input('Label', () => p.label, set(p, 'label'))),
    el('div', { class: 'row' }, pick('Kind', (data.kinds || []).map((k) => [k, k]), () => p.kind || 'text', (v) => { p.kind = v; if (v !== 'choice') p.options = []; redraw(); }),
      p.kind === 'choice' ? words('Options', () => p.options || [], set(p, 'options')) : null,
      input('Default', () => p.default, set(p, 'default'), { class: 'mono' })),
    el('div', { class: 'row' }, tick('Required', () => p.required, set(p, 'required')), button('Remove', () => { B.params.splice(i, 1); changed(); redraw(); }, 'btn ghost sm')));
  const extraBox = el('textarea', { class: 'mono ci-extra', rows: 8, spellcheck: false, 'aria-label': 'Extra cloud-config', placeholder: '#cloud-config\nsnap:\n  commands:\n    - [snap, install, jq]' });
  extraBox.value = B.extra || '';
  extraBox.addEventListener('input', () => { B.extra = extraBox.value; changed(); });
  const extraProblems = el('ul', { class: 'wl-check ci-extra-problems' });
  const showProblems = (list) => {
    E.extraProblems = (list || []).filter((t) => /^extra\b/i.test(t));
    extraProblems.replaceChildren(...E.extraProblems.map((t) => text('li', t, 'lv-crit')));
  };
  const net = B.network;
  const left = el('fieldset', { class: 'stack ci-left', disabled: !editable },
    nameInput ? el('label', { class: 'field col' }, el('span', {}, 'Name'), nameInput) : el('div', { class: 'row' }, el('b', {}, opts.name), E.detail ? text('span', `v${E.detail.version}`, 'muted small') : null),
    input('Note (optional)', () => B.note, set(B, 'note'), { maxLength: 200, placeholder: 'web servers in the DMZ' }),
    input('Host name', () => B.hostname, (v) => { B.hostname = v.trim(); }, { class: 'mono', placeholder: '{name} or {name}.{domain}' }),
    sec('Users', () => (B.users.length ? B.users.map((u) => u.name || '?').join(', ') : 'none beyond the login account'), (redraw) => [
      text('p', 'The login account StorageForge uses comes from each VM step and is always added first.', 'muted small'),
      el('datalist', { id: `ci-vk-${E.uid}` }, ...(CI.keys || []).map((k) => new Option(k, k))),
      ...B.users.map((u, i) => userCard(u, i, redraw)),
      button('+ User', () => { B.users.push({ name: '', gecos: '', shell: '', groups: [], sudo: 'none', ssh_keys: [], password_secret: '' }); changed(); redraw(); }, 'btn ghost sm')]),
    sec('Packages', () => [B.packages.length ? B.packages.join(', ') : 'none', B.package_update ? 'update first' : '', B.package_upgrade ? 'upgrade first' : ''].filter(Boolean).join(' · '), () => [
      words('Packages', () => B.packages, set(B, 'packages'), { class: 'mono', placeholder: 'nginx chrony' }),
      el('div', { class: 'row' }, tick('Update the package lists first', () => B.package_update, set(B, 'package_update')), tick('Upgrade what is installed first', () => B.package_upgrade, set(B, 'package_upgrade')))]),
    sec('Time and language', () => [B.timezone, B.locale, B.ntp_servers.length ? `NTP ${B.ntp_servers.join(', ')}` : ''].filter(Boolean).join(' · ') || "the image's own", () => [
      el('div', { class: 'row' }, input('Time zone', () => B.timezone, (v) => { B.timezone = v.trim(); }, { class: 'mono', placeholder: 'Europe/Berlin or UTC' }),
        input('Locale', () => B.locale, (v) => { B.locale = v.trim(); }, { class: 'mono', placeholder: 'en_GB.UTF-8' })),
      words('NTP servers', () => B.ntp_servers, set(B, 'ntp_servers'), { class: 'mono', placeholder: 'ntp.example.net' })]),
    sec('Files', () => (B.write_files.length ? B.write_files.map((f) => f.path || '?').join(', ') : 'none'), (redraw) => [
      text('p', 'A file\'s text is stored in clear in the template and shown in the preview, the script and the exports: everyone who may read templates reads it. '
        + 'For a token or a password, choose a vault secret instead.', 'muted small'),
      ...B.write_files.map((f, i) => fileCard(f, i, redraw)),
      button('+ File', () => { B.write_files.push({ path: '', owner: 'root:root', mode: '0644', content: '', content_secret: '', append: false, defer: false }); changed(); redraw(); }, 'btn ghost sm')]),
    sec('Commands', () => [B.runcmd.length ? `${ciPlural(B.runcmd.length, 'command')} at first boot` : '', B.bootcmd.length ? `${ciPlural(B.bootcmd.length, 'command')} on every boot` : ''].filter(Boolean).join(' · ') || 'none', (redraw) => [
      text('p', 'Each command is a list of words, one per box, never a line of shell. They run as root on the new VM.', 'muted small'),
      text('h3', 'At first boot, once'), ...commandList('runcmd', redraw),
      text('h3', 'On every boot, early'), ...commandList('bootcmd', redraw)]),
    sec('Disks', () => [B.mounts.length ? ciPlural(B.mounts.length, 'mount') : '', B.swap && B.swap.size ? `swap ${B.swap.size}` : '', B.growpart ? 'grow the root partition' : 'root partition left as it is'].filter(Boolean).join(' · '), (redraw) => [
      ...B.mounts.map((m, i) => el('div', { class: 'row ci-mount' },
        input('Device', () => m.device, (v) => { m.device = v.trim(); }, { class: 'mono', placeholder: 'LABEL=data' }),
        input('Mount point', () => m.path, (v) => { m.path = v.trim(); }, { class: 'mono', placeholder: '/srv' }),
        input('Filesystem', () => m.fs || 'auto', (v) => { m.fs = v.trim(); }, { class: 'mono' }),
        input('Options', () => m.options || 'defaults,nofail', (v) => { m.options = v.trim(); }, { class: 'mono' }),
        minus('Remove this mount', () => { B.mounts.splice(i, 1); changed(); redraw(); }))),
      button('+ Mount', () => { B.mounts.push({ device: '', path: '', fs: 'auto', options: 'defaults,nofail' }); changed(); redraw(); }, 'btn ghost sm'),
      el('div', { class: 'row' }, input('Swap file size (empty: none)', () => (B.swap ? B.swap.size : ''), (v) => { B.swap = v.trim() ? { size: v.trim(), path: (B.swap && B.swap.path) || '/swap.img' } : null; }, { class: 'mono', placeholder: '2G' }),
        input('Swap file path', () => (B.swap ? B.swap.path : '/swap.img'), (v) => { if (B.swap) B.swap.path = v.trim(); }, { class: 'mono' })),
      tick('Grow the root partition to fill its disk', () => B.growpart, set(B, 'growpart'))]),
    sec('Network', () => ({ image: 'left to the image', dhcp: 'DHCP on the first card', static: `fixed: ${net.interfaces.flatMap((f) => f.addresses).join(', ') || 'no address yet'}` }[net.mode] || net.mode), (redraw) => [
      radios('Network', [['image', 'Leave it to the image'], ['dhcp', 'DHCP'], ['static', 'Fixed addresses']], () => net.mode, (v) => {
        net.mode = v;
        if (v !== 'static') net.interfaces = [];
        else if (!net.interfaces.length) net.interfaces.push({ match: 'en*', addresses: [], gateway4: '', gateway6: '', dns: [], search: [] });
      }, () => redraw()),
      ...(net.mode === 'static' ? [...net.interfaces.map((f, i) => ifaceCard(f, i, redraw)),
        button('+ Card', () => { net.interfaces.push({ match: '', addresses: [], gateway4: '', gateway6: '', dns: [], search: [] }); changed(); redraw(); }, 'btn ghost sm')] : [])]),
    sec('When done', () => ({ none: 'nothing', poweroff: 'power off', reboot: 'reboot' }[B.power_state.mode] || B.power_state.mode), () => [
      pick('When cloud-init is done', [['none', 'Nothing'], ['poweroff', 'Power off'], ['reboot', 'Reboot']], () => B.power_state.mode, set(B.power_state, 'mode')),
      el('div', { class: 'row' }, input('After, in minutes', () => String(B.power_state.delay || 0), (v) => { B.power_state.delay = /^\d+$/.test(v.trim()) ? Number(v.trim()) : v; }, { inputMode: 'numeric' }),
        input('Message (optional)', () => B.power_state.message, set(B.power_state, 'message'), { maxLength: 200 }))]),
    sec('Parameters', () => (B.params.length ? B.params.map((p) => p.name || '?').join(', ') : 'none: {name} and {domain} always exist'), (redraw) => [
      text('p', 'A parameter is filled in per VM, in the VM step. Use it as {word} in the host name, a file\'s path or contents, a mount, or the network.', 'muted small'),
      ...B.params.map((p, i) => paramRow(p, i, redraw)),
      button('+ Parameter', () => { B.params.push({ name: '', label: '', kind: 'text', options: [], default: '', required: false }); changed(); redraw(); }, 'btn ghost sm')]),
    sec('Extra (raw cloud-config)', () => (B.extra && B.extra.trim() ? `${B.extra.trim().split('\n').length} lines` : 'none'), () => [
      text('p', CI_EXTRA_HELP, 'muted small'), extraBox, extraProblems]));

  // the right column: the preview, for any system that takes a template now
  preview = ciPreview({ targets: data.template_targets || ['vm-create'], target: 'vm-create', source: () => ({ template: B }), params: () => B.params, onProblems: showProblems });

  // the footer: versions, compare, what changed, save, remove
  const status = el('div', { class: 'stack ci-status', role: 'status' });
  const noteBox = el('input', { type: 'text', maxLength: 200, 'aria-label': 'What changed (optional)', placeholder: 'What changed (optional)' });
  const foot = el('div', { class: 'stack' });
  const compareOut = el('ul', { class: 'ci-compare small' });
  function drawFoot() {
    const d = E.detail;
    const versions = d ? d.versions.map((v) => v.version) : [];
    const verSel = d ? el('select', { 'aria-label': 'Version shown' }, ...d.versions.map((v) => new Option(`v${v.version} · ${ciDay(v.created_at)} · ${v.author}${v.version === d.current_version ? ' (newest)' : ''}`, v.version))) : null;
    if (verSel) {
      verSel.value = String(d.version);
      verSel.addEventListener('change', async () => {
        try { const nd = await getJSON(`/api/cloudinit/templates/${encodeURIComponent(opts.name)}?version=${verSel.value}`); ciEditor(box, { ...opts, detail: nd, body: nd.template }); } catch (err) { notify(err.message, 'error'); }
      });
    }
    const a = el('select', { 'aria-label': 'Compare from' }, ...versions.map((v) => new Option(`v${v}`, v)));
    const b = el('select', { 'aria-label': 'Compare to' }, ...versions.map((v) => new Option(`v${v}`, v)));
    if (versions.length > 1) { a.value = String(versions[1]); b.value = String(versions[0]); }
    const cmp = versions.length > 1 ? el('details', { class: 'ci-cmp' }, el('summary', {}, 'Compare…'),
      el('div', { class: 'row' }, a, text('span', 'with', 'muted small'), b, button('Compare', async () => {
        try {
          const r = await getJSON(`/api/cloudinit/templates/${encodeURIComponent(opts.name)}/compare?a=${a.value}&b=${b.value}`);
          compareOut.replaceChildren(...r.changes.map((s) => text('li', s)));
        } catch (err) { compareOut.replaceChildren(text('li', err.message, 'st-failed')); }
      }, 'btn sm')), compareOut) : null;
    const next = d ? d.current_version + 1 : 1;
    const newer = d && d.version !== d.current_version ? text('p', `This is v${d.version}; v${d.current_version} is the newest. Saving makes v${next} from what is shown here.`, 'st-warn small') : null;
    const used = (data.templates || []).find((t) => t.name === opts.name);
    foot.replaceChildren(
      d ? el('div', { class: 'row' }, el('label', { class: 'field' }, el('span', {}, 'Version'), verSel), cmp) : null,
      d ? text('p', 'A saved plan keeps the version it was saved with: a new version reaches a VM step only when its plan is saved again.', 'muted small') : null,
      newer, status,
      editable ? noteBox : null,
      el('div', { class: 'row end' },
        opts.onBack ? button('Back to the list', opts.onBack, 'btn ghost sm') : null,
        editable && d && !d.removed_at ? button('Remove', async () => {
          const n = used ? used.used_by : 0;
          const body = n ? `${ciPlural(n, 'saved plan')} use${n === 1 ? 's' : ''} ${opts.name} and keep${n === 1 ? 's' : ''} working; it can no longer be chosen for new steps.`
            : `No saved plan uses ${opts.name}. It can no longer be chosen for new steps, and its versions are kept.`;
          if (!(await confirmDialog({ title: `Remove ${opts.name}?`, body, confirm: 'Remove', danger: true }))) return;
          try {
            const r = await (await api(`/api/cloudinit/templates/${encodeURIComponent(opts.name)}`, { method: 'DELETE' })).json();
            notify(r.message, 'info');
            await ciData(true);
            if (opts.onBack) opts.onBack();
          } catch (err) { notify(err.message, 'error'); }
        }, 'btn ghost sm') : null,
        editable ? button(`Save as v${next}`, save, 'btn pri sm cisave') : null));
  }
  async function save() {
    const name = tname();
    status.replaceChildren();
    if (!name) { status.replaceChildren(text('p', 'Give the template a name.', 'st-failed small')); return; }
    try {
      const r = await (await api(`/api/cloudinit/templates/${encodeURIComponent(name)}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ template: B, note: noteBox.value.trim() }) })).json();
      E.dirty = false;
      notify(`Saved ${r.name} v${r.version}.`, 'info');
      for (const w of r.warnings || []) notify(w, 'warn');
      await ciData(true);
      if (opts.onSaved) { opts.onSaved(r); return; }
      const nd = await getJSON(`/api/cloudinit/templates/${encodeURIComponent(r.name)}`);
      ciEditor(box, { ...opts, name: r.name, detail: nd, body: nd.template, data: CI.data });
    } catch (err) {
      const problems = (err.body && err.body.problems) || [err.message];
      status.replaceChildren(text('p', 'Not saved:', 'st-failed small'), el('ul', { class: 'wl-check' }, ...problems.map((t) => text('li', t, 'lv-crit'))));
      showProblems(problems);
    }
  }
  drawFoot();
  box.replaceChildren(
    el('h2', {}, E.detail ? `Cloud-init template ${opts.name}` : 'New cloud-init template'),
    editable ? null : text('p', 'Your account may read templates but not change them: that takes cloudinit.edit.', 'muted small'),
    el('div', { class: 'ci-cols' }, left, preview.node),
    foot);
  sums.forEach((f) => f());
  preview.now();
  if (nameInput) nameInput.focus();
  ciVaultKeys().then((ks) => { const dl = box.querySelector(`#ci-vk-${E.uid}`); if (dl) dl.replaceChildren(...ks.map((k) => new Option(k, k))); });
  if (CI.secrets === null) ciVaultSecrets().then(() => E.redrawSecrets.forEach((f) => f()));
  return E;
}

/* ── the list ─────────────────────────────────────────────────────── */
async function ciList(box, { removed = false } = {}) {
  let data;
  try { data = await (removed ? getJSON('/api/cloudinit/templates?removed=1') : ciData(true)); } catch (err) { box.replaceChildren(text('p', err.message, 'st-failed')); return; }
  CI.data = removed ? { ...data } : data;
  const editable = can('cloudinit.edit');
  const back = () => ciList(box, { removed });
  const open = async (name) => {
    try { const d = await getJSON(`/api/cloudinit/templates/${encodeURIComponent(name)}`); ciEditor(box, { name, detail: d, body: d.template, data, onBack: back }); } catch (err) { notify(err.message, 'error'); }
  };
  const fresh = (name, body) => ciEditor(box, { name, body, data, onBack: back });
  const file = el('input', { type: 'file', accept: '.json,application/json', hidden: true });
  file.addEventListener('change', async () => {
    const f = file.files[0];
    if (!f) return;
    try {
      const o = JSON.parse(await f.text());
      const body = o && typeof o.template === 'object' ? o.template : o;
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('the file holds no template: a JSON object of its fields');
      fresh(String(o.name || f.name.replace(/\.json$/i, '')).replace(/[^A-Za-z0-9._-]/g, '-').replace(/^[._-]+/, '').slice(0, 64), body);
    } catch (err) { notify(`Not imported: ${err.message}`, 'error'); }
  });
  const showRemoved = el('input', { type: 'checkbox', checked: removed });
  showRemoved.addEventListener('change', () => ciList(box, { removed: showRemoved.checked }));
  const rows = data.templates.map((t) => el('div', { class: 'card stack ci-row', 'data-name': t.name },
    el('div', { class: 'row' }, el('b', {}, t.builtin ? 'Login only' : t.name), t.note ? text('span', t.note, 'muted small') : null,
      t.removed_at ? text('span', 'removed', 'pill broken') : null),
    text('span', t.builtin ? 'built in' : `v${t.newest.version} · ${ciDay(t.newest.created_at)} · ${t.newest.author}`, 'muted small'),
    text('p', t.summary || '', 'small ci-line'),
    el('div', { class: 'row ci-fits' }, ...(t.fits || []).map((f) => el('span', { class: `pill ${f.ok ? 'protected' : 'broken'}`, title: f.ok ? `a ${f.step} step on ${f.system} takes it` : f.reason }, `${f.system} ${f.ok ? '✓' : '✗'}`))),
    t.builtin ? null : text('span', t.used_by ? `${ciPlural(t.used_by, 'saved plan')}: ${[...new Set(t.plans.map((p) => p.plan))].join(', ')}` : 'no saved plan uses it', 'muted small'),
    el('div', { class: 'row end' }, t.builtin ? (editable ? button('Copy to edit', () => fresh('', {}), 'btn sm') : null)
      : button(editable && !t.removed_at ? 'Edit' : 'Open', () => open(t.name), 'btn sm'))));
  box.replaceChildren(
    el('h2', {}, 'Cloud-init templates'),
    text('p', 'What a new VM is given at first boot beyond its login account: users, packages, files, commands, the network. A VM step names a template on its First boot page, and saving the plan keeps that version, so changing a template never changes a saved plan.', 'muted small'),
    el('div', { class: 'row' }, editable ? button('+ New template', () => fresh('', {}), 'btn pri sm') : null,
      editable ? button('Import JSON', () => file.click(), 'btn sm') : null, file,
      el('label', { class: 'check' }, showRemoved, 'Show removed ones')),
    el('div', { class: 'stack ci-list' }, ...rows),
    el('div', { class: 'row end' }, button('Close', () => box.closest('dialog').close(), 'btn ghost sm')));
}

/* the toolbar's button: the list in a dialog of its own */
function ciOpen() {
  const { box } = ciDialog('Cloud-init templates');
  box.replaceChildren(text('p', 'Loading…', 'muted'));
  ciList(box);
}

/* ── the wizard's First boot page ─────────────────────────────────── */
/* sf: stepFields of the VM step. The panel writes the template into its cloudinit field (a bare name for the newest version, NAME@N for
   another; the save pins it) and the parameters into cloudinit_values, so the plan holds them as the Changes form would. */
function ciStepPanel(sf, { type, host }) {
  const field = sf.controls.cloudinit, valuesField = sf.controls.cloudinit_values;
  const m = ciField.exec(String(field.value || '').trim());
  const S = { name: m && m[1].toLowerCase() !== 'login-only' ? m[1] : '', version: m && m[2] ? Number(m[2]) : null, detail: null, body: null, values: ciDecodeValues(valuesField ? valuesField.value : '') };
  const target = CI_STEP_TARGET[type] || type;
  const tplSel = el('select', { 'aria-label': 'Template' }, new Option('Login only', ''));
  const verSel = el('select', { 'aria-label': 'Version' });
  const verLabel = el('label', { class: 'field col', hidden: true }, el('span', {}, 'Version'), verSel);
  const note = el('p', { class: 'muted small ci-stepnote' });
  const paramsBox = el('div', { class: 'stack' });
  const preview = ciPreview({ target, source: () => (S.name ? { name: S.name, ...(S.version ? { version: S.version } : {}) } : { name: 'login-only' }), values: () => S.values, vm: () => sf.read() });
  const prevBox = el('details', { class: 'ci-stepprev' }, el('summary', {}, `Preview, for ${CI_FOR[target] || target} on ${host}`), preview.node);
  prevBox.addEventListener('toggle', () => { if (prevBox.open) preview.now(); });
  function write() {
    field.value = S.name ? (S.version ? `${S.name}@${S.version}` : S.name) : '';
    const declared = new Set(((S.body && S.body.params) || []).map((p) => p.name));
    if (valuesField) valuesField.value = ciEncodeValues(Object.fromEntries(Object.entries(S.values).filter(([k]) => declared.has(k))));
    field.dispatchEvent(new Event('input', { bubbles: true }));
    if (prevBox.open) preview.refresh();
  }
  function drawParams() {
    const ps = (S.body && S.body.params) || [];
    const box = (p) => {
      const input = p.kind === 'choice' ? el('select', {}, new Option(p.default ? `${p.default} (default)` : '(choose)', ''), ...p.options.map((o) => new Option(o, o)))
        : el('input', { type: 'text', class: 'mono', autocomplete: 'off', spellcheck: false, placeholder: p.default || '' });
      input.value = S.values[p.name] || '';
      const upd = () => { S.values[p.name] = input.value.trim(); write(); };
      input.addEventListener('input', upd);
      input.addEventListener('change', upd);
      return el('label', { class: 'field col' }, el('span', {}, `${p.label || p.name}${p.required ? '' : ' (optional)'}`), input);
    };
    const req = ps.filter((p) => p.required), opt = ps.filter((p) => !p.required);
    paramsBox.replaceChildren(...req.map(box), opt.length ? el('details', {}, el('summary', {}, req.length ? 'More' : 'Parameters'), ...opt.map(box)) : null);
  }
  async function loadList() {
    let data;
    try { data = await ciData(true); } catch (err) { note.textContent = err.message; return; }
    const mine = data.templates.filter((t) => !t.builtin);
    const login = data.templates.find((t) => t.builtin);
    tplSel.replaceChildren(new Option(`Login only: ${login ? login.summary : 'the login account only'}`, ''), ...mine.map((t) => new Option(`${t.name}: ${t.summary}`, t.name)));
    if (S.name && !mine.some((t) => t.name.toLowerCase() === S.name.toLowerCase())) tplSel.append(new Option(`${S.name} (removed or not found)`, S.name));
    tplSel.value = mine.find((t) => t.name.toLowerCase() === S.name.toLowerCase())?.name || S.name;
  }
  async function loadTemplate() {
    S.detail = null; S.body = null;
    if (!S.name) { verLabel.hidden = true; note.textContent = 'The VM gets the login account of its Access page, as before templates.'; drawParams(); return; }
    try {
      S.detail = await getJSON(`/api/cloudinit/templates/${encodeURIComponent(S.name)}${S.version ? `?version=${S.version}` : ''}`);
      S.name = S.detail.name;
      S.body = S.detail.template;
    } catch (err) { note.textContent = err.message; drawParams(); return; }
    const d = S.detail;
    verSel.replaceChildren(new Option(`v${d.current_version} (newest)`, ''), ...d.versions.filter((v) => v.version !== d.current_version).map((v) => new Option(`v${v.version} · ${ciDay(v.created_at)}`, v.version)));
    verSel.value = S.version && S.version !== d.current_version ? String(S.version) : '';
    verLabel.hidden = false;
    note.textContent = `${d.note ? `${d.note}. ` : ''}Saving the plan keeps this version: a later edit of ${d.name} reaches this step only when the plan is saved again.`;
    drawParams();
  }
  tplSel.addEventListener('change', async () => { S.name = tplSel.value; S.version = null; await loadTemplate(); write(); });
  verSel.addEventListener('change', async () => { S.version = Number(verSel.value) || null; await loadTemplate(); write(); });
  const make = can('cloudinit.edit') && CI_MAKE_FROM.includes(type) ? button('Make a template from this VM…', async () => {
    let made, data;
    try {
      made = await (await postJSON('/api/cloudinit/from-step', { type, host, params: sf.read() })).json();
      data = await ciData(true);
    } catch (err) { notify(err.message, 'error'); return; }
    const { box, close } = ciDialog('Make a template from this VM');
    ciEditor(box, { name: made.name, body: made.template, data, onBack: close, onSaved: async (r) => {
      close();
      S.name = r.name; S.version = r.version;
      await loadList(); await loadTemplate(); write();
    } });
    box.prepend(text('p', 'The login account stays in each VM step: this template holds what the step says beyond it.', 'muted small'));
  }, 'btn sm ci-make') : null;
  const node = el('div', { class: 'stack ci-step' },
    el('label', { class: 'field col' }, el('span', {}, 'Template'), tplSel), verLabel, note, paramsBox, prevBox, make);
  loadList().then(loadTemplate);
  return { node };
}
