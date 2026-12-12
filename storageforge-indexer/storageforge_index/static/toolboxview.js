'use strict';
/* Toolbox (toolbox.py, tbadapters.py, routes_toolbox.py; docs/toolbox.md): the catalog, a card per host with the tools on it, and one tool
   at a time, the way a deep link names it (#/topo/toolbox?host=gw-01&tool=wireguard, or the older #host=gw-01&tab=toolbox&tool=wireguard).
   A tool is shown at its GUI level: a link to its own UI, status tiles, or a panel with actions. Installing, removing and every action
   save a change plan and run nothing: the plan is deployed from Changes, report first. A custom entry is signed on the operator's machine
   with the command shown; this page only sends the signature to be checked. A cancelled dialog changes nothing and redraws nothing. */

const TB = { tool: null, cat: null, inst: null, may: false, tiles: {} };
const TB_HEALTH = { ok: '✓ running', down: '✕ down', warn: '! needs a look', missing: '✕ not found', staged: '… staged, not deployed yet', unavailable: '! status unavailable', unknown: '? unknown' };
const TB_TRUST = { 'release-signed': '✓ signed by the release key', packaged: 'packaged with this version, not release-signed yet', 'operator-signed': '✓ signed by an operator key',
  unsigned: '! not signed', refused: '✕ refused' };
const tbMsg = (msg, ok) => { const m = $('#toolboxmsg'); m.hidden = false; m.className = ok ? 'st-ok' : 'st-failed'; m.replaceChildren(msg); announce(String(msg)); };
const tbDo = async (fn) => { try { await fn(); } catch (err) { tbMsg(err.message, false); } };
const tbLevel = (s) => s === 'ok' ? 'st-ok' : s === 'crit' || s === 'down' || s === 'missing' ? 'st-failed' : 'st-warn';

function tbRouteParams() { return TB.tool ? { tool: TB.tool } : {}; }
function tbTakeLink(q) { TB.tool = q.get('tool') || null; }

function tbStaged(got, what) {
  const box = sfNode('span', {}, `${what}: saved as the change plan #${got.plan_id}. Nothing has run: check and deploy it from Changes. `,
    button('Open Changes', () => showTab('changes'), 'btn ghost sm'));
  // a preshared key made for a new WireGuard peer: this answer is the only time the page has it
  if (got.psk) {
    box.append(sfNode('span', { class: 'stack tbpsk' },
      sfNode('b', {}, 'The preshared key for the peer device, shown this once:'),
      sfNode('pre', { class: 'mono' }, got.psk.line),
      sfNode('small', {}, `Put this line in the [Peer] section of the device's configuration. The controller keeps it in the vault as ${got.psk.name} and sends it only to this host's wg-peer step; it is not shown again.`)));
  }
  tbMsg(box, true);
}

function tbTiles(st) {
  if (!st) return sfNode('p', { class: 'muted' }, 'No reading of this tool yet: the next infrastructure reading of the host shows it.');
  return sfNode('div', { class: 'stack' },
    sfNode('p', {}, sfNode('span', { class: tbLevel(st.health) }, TB_HEALTH[st.health] || st.health), ' · read ', timeEl(st.checked_at),
      st.version ? ` · version ${st.version}` : ''),
    sfNode('ul', { class: 'tbtiles' }, (st.tiles || []).map((t) => sfNode('li', { class: tbLevel(t.level) }, sfNode('b', {}, `${t.label}: `), t.value))),
    st.error ? sfNode('p', { class: 'st-warn' }, st.error) : null);
}

function tbLinks(links) {
  return (links || []).map((l) => sfNode('p', { class: 'tblink' },
    sfNode('a', { href: l.url, target: '_blank', rel: 'noopener noreferrer' }, l.label),
    l.tunnel ? sfNode('span', { class: 'muted' }, ' · it listens on the host itself: first run ', sfNode('code', {}, l.tunnel)) : null,
    l.sso ? sfNode('span', { class: 'muted' }, ` · ${l.sso}`) : null));
}

function tbPeers(st) {
  if (!st || !(st.peers || []).length) return null;
  return sfNode('table', { class: 'tbpeers' }, sfNode('caption', {}, 'Peers'),
    sfNode('thead', {}, sfNode('tr', {}, ['Interface', 'Public key', 'Addresses', 'Endpoint', 'Last handshake', 'Preshared key', 'Peer config & QR'].map((h) => sfNode('th', { scope: 'col' }, h)))),
    sfNode('tbody', {}, st.peers.map((p) => {
      let qrCell = sfNode('td', {}, '—');
      if (p.config) {
        const det = sfNode('details', {}, sfNode('summary', {}, 'Show QR & config'), sfNode('pre', {}, p.config));
        if (p.qr_svg) {
          const img = sfNode('img', { alt: `QR code for peer ${p.public_key}`, width: '160', height: '160',
            src: `data:image/svg+xml;utf8,${encodeURIComponent(p.qr_svg)}` });
          det.append(img);
        }
        qrCell = sfNode('td', {}, det);
      }
      return sfNode('tr', {}, sfNode('td', {}, p.iface), sfNode('td', {}, sfNode('code', {}, p.public_key)),
        sfNode('td', {}, (p.allowed_ips || []).join(', ') || 'none'), sfNode('td', {}, p.endpoint || 'it calls in'),
        sfNode('td', {}, p.handshake ? timeEl(p.handshake) : 'never'), tbPsk(p.psk), qrCell);
    })));
}

// whether the reading saw a preshared key on the peer: none means its handshake is X25519 alone; a reading from before the line is "not read"
function tbPsk(psk) {
  if (psk === true) return sfNode('td', {}, 'set');
  if (psk === false) return sfNode('td', { class: 'st-warn', title: 'Its handshake is X25519 alone: add the peer again with a preshared key' }, 'none');
  return sfNode('td', { class: 'muted' }, 'not read');
}

async function tbAction(host, tool, a) {
  const fields = a.fields.map((f) => ({ name: f.name, label: f.label, required: !!f.required, placeholder: f.options ? f.options.join(', ') : '',
    value: f.default ?? (f.options && f.options.length === 1 ? f.options[0] : ''), validate: (v) => (f.required && !v ? `${f.label} is required`
      : f.options && v && !f.options.includes(v) ? `${f.label} is one of ${f.options.join(', ')}` : '') }));
  let values = {};
  if (fields.length) {
    values = await formDialog({ title: `${a.label} on ${host}`, body: 'This saves a change plan with the step it takes. Nothing changes on the host until the plan is deployed.', fields, confirm: 'Save the plan' });
    if (!values) return;                               // cancelled: nothing is sent and the page stays as it is
  } else if (!(await confirmDialog({ title: `${a.label} on ${host}?`, body: 'This saves a change plan. Nothing changes on the host until the plan is deployed.', confirm: 'Save the plan' }))) return;
  const got = await (await postJSON(`/api/toolbox/${encodeURIComponent(host)}/${encodeURIComponent(tool)}/actions/${encodeURIComponent(a.id)}`, { values })).json();
  tbStaged(got, a.label);
}

function tbHostCard(host, tools) {
  const card = sfNode('li', { class: 'card tbhost', 'data-host': host }, sfNode('h4', {}, host));
  if (!tools.length) card.append(sfNode('p', { class: 'muted' }, 'No tool from the catalog was found or staged here.'));
  for (const t of tools) {
    const entry = (TB.cat.entries || []).find((e) => e.id === t.tool) || { name: t.tool };
    const inst = (TB.inst.installs || []).find((i) => i.host === host && i.tool === t.tool);
    const st = (TB.inst.status || []).find((s) => s.host === host && s.tool === t.tool);
    const health = st ? st.health : inst ? (inst.status === 'staged' ? 'staged' : 'unknown') : 'unknown';
    card.append(sfNode('div', { class: 'tbrow', 'data-tool': t.tool },
      sfNode('b', {}, entry.name), ' ', sfNode('span', { class: tbLevel(health) }, TB_HEALTH[health] || health),
      inst ? sfNode('span', { class: 'muted' }, ` · ${inst.method}, ${inst.status}`) : sfNode('span', { class: 'muted' }, ' · found, not installed from here'),
      ' ', button('Open', () => tbOpen(t.tool, host), 'btn ghost sm')));
  }
  return card;
}

function tbOpen(tool, host) {
  TB.tool = tool;
  if (host && host !== S.host && [...$('#host').options].some((o) => o.value === host)) { const pick = $('#host'); pick.value = host; pick.dispatchEvent(new Event('change')); }
  routeSync();
  loadToolbox();
}

function tbField(label, input, hint) { return sfNode('label', { class: 'sf-field' }, sfNode('span', {}, label), input, hint ? sfNode('small', {}, hint) : null); }

function tbModal(title, bodyNodes, confirmLabel, onConfirm) {
  return new Promise((resolve) => {
    const dlg = sfNode('dialog', { class: 'sf-dialog' });
    const err = sfNode('p', { class: 'st-failed', hidden: true });
    const cancel = button('Cancel', () => { dlg.close(); resolve(null); }, 'btn ghost');
    const ok = button(confirmLabel, async () => {
      err.hidden = true;
      ok.disabled = true;
      try {
        const res = await onConfirm();
        if (res === false) { ok.disabled = false; return; }
        dlg.close();
        resolve(res);
      } catch (e) {
        err.textContent = e.message || String(e);
        err.hidden = false;
        ok.disabled = false;
      }
    }, 'btn pri');
    dlg.append(sfNode('h3', {}, title), ...bodyNodes, err, sfNode('div', { class: 'row end' }, cancel, ok));
    dlg.addEventListener('cancel', () => resolve(null));
    dlg.addEventListener('close', () => dlg.remove());
    document.body.append(dlg);
    dlg.showModal();
  });
}

async function tbSignCustomDialog(id, signCmd) {
  let cmd = signCmd;
  if (!cmd) {
    const entry = await getJSON(`/api/toolbox/catalog/${encodeURIComponent(id)}`);
    cmd = entry.sign || '';
  }
  // Never trim the signature textarea: the controller verifies the exact bytes ssh-keygen wrote.
  const area = sfNode('textarea', { id: 'tbsignsig', rows: 8, spellcheck: false, placeholder: '-----BEGIN SSH SIGNATURE-----' });
  const got = await tbModal(`Add signature for ${id}`, [
    sfNode('p', { class: 'muted' }, 'Sign the saved YAML on your own machine with your operator SSH key and paste the .sig text unchanged below:'),
    cmd ? sfNode('p', {}, sfNode('code', {}, cmd)) : null,
    tbField('Signature (.sig)', area),
  ].filter(Boolean), 'Verify and save signature', async () => {
    const res = await (await postJSON('/api/toolbox/catalog/sign', { id, signature: area.value })).json();
    return res;
  });
  if (!got) return;
  tbMsg(`Signed ${got.id}: ${got.why}.`, true);
  loadToolbox();
}

async function tbCatalogUpdateDialog() {
  const manIn = sfNode('input', { id: 'tbupdman', type: 'file', accept: '.json,application/json' });
  const sigIn = sfNode('input', { id: 'tbupdsig', type: 'file', accept: '.sig,text/plain' });
  const entIn = sfNode('input', { id: 'tbupdent', type: 'file', multiple: true, accept: '.yaml,.yml,.json' });
  const got = await tbModal('Install catalog update', [
    sfNode('p', { class: 'muted' }, 'Select the catalog manifest (catalog.json), its dual signature (catalog.json.sig, unchanged), and the entry YAML files (or a single entries JSON map).'),
    sfNode('p', { class: 'muted small' }, 'Release signing commands (in order): ',
      sfNode('code', {}, 'ssh-keygen -Y sign -f release -n storageforge-catalog catalog.json'), ' then ',
      sfNode('code', {}, 'python -m storageforge_index.pqsign sign --key release.mldsa87 --namespace storageforge-catalog catalog.json >> catalog.json.sig')),
    tbField('Manifest (catalog.json)', manIn),
    tbField('Signature (catalog.json.sig)', sigIn),
    tbField('Entries (.yaml files or entries .json)', entIn),
  ], 'Verify and install update', async () => {
    if (!manIn.files || !manIn.files[0]) throw new Error('Choose a manifest file (catalog.json).');
    if (!sigIn.files || !sigIn.files[0]) throw new Error('Choose a signature file (catalog.json.sig).');
    if (!entIn.files || !entIn.files.length) throw new Error('Choose the entry YAML files (or an entries JSON file).');
    const manifest = await manIn.files[0].text();
    const signature = await sigIn.files[0].text();
    let entries = {};
    if (entIn.files.length === 1 && entIn.files[0].name.endsWith('.json')) {
      const parsed = JSON.parse(await entIn.files[0].text());
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Entries JSON must be an object mapping tool id to YAML text.');
      entries = parsed;
    } else {
      for (const f of entIn.files) {
        const tid = f.name.replace(/\.(yaml|yml)$/i, '');
        entries[tid] = await f.text();
      }
    }
    return await (await postJSON('/api/toolbox/catalog/update', { manifest, signature, entries })).json();
  });
  if (!got) return;
  tbMsg(`Installed catalog update serial ${got.serial} (${(got.entries || []).length} entries).`, true);
  loadToolbox();
}

async function tbAddDashTile(toolId, toolName) {
  const kind = `tool:${toolId}`;
  const { dashboards } = await getJSON('/api/security/dash');
  let target = (dashboards || [])[0] || { name: 'My dashboard', layout: [] };
  if ((dashboards || []).length > 1) {
    const names = dashboards.map((d) => d.name);
    const f = await formDialog({
      title: `Add ${toolName} tile to Security dashboard`,
      body: `Available dashboards: ${names.join(', ')}.`,
      fields: [{ name: 'name', label: 'Dashboard name', value: target.name, required: true }],
      confirm: 'Add tile',
    });
    if (!f) return;
    target = dashboards.find((d) => d.name === f.name) || { name: f.name, layout: [] };
  }
  const layout = [...(target.layout || []), { kind, w: 1, h: 1 }];
  await postJSON('/api/security/dash', { name: target.name, layout });
  tbMsg(`Added ${toolName} tile (${kind}) to security dashboard "${target.name}".`, true);
}

function tbInstallForm(e, host) {
  const method = sfNode('select', { id: 'tbmethod' }, sfNode('option', { value: '' }, 'the safest this host can take'),
    e.methods.map((m) => sfNode('option', { value: m }, (e.method_labels || {})[m] || m)));
  const exposure = sfNode('select', { id: 'tbexposure' }, sfNode('option', { value: '' }, `as the entry says (${e.exposure.default})`),
    ['loopback', 'management', 'any'].map((x) => sfNode('option', { value: x }, x)));
  const bind = sfNode('input', { id: 'tbbind', autocomplete: 'off', spellcheck: false, placeholder: '10.0.10.5' });
  const allow = sfNode('input', { id: 'tballow', autocomplete: 'off', spellcheck: false, placeholder: '192.168.1.0/24' });
  const inputs = (e.inputs || []).map((i) => [i, sfNode('input', { id: `tbin-${i.name}`, value: i.default || '', autocomplete: 'off', spellcheck: false })]);
  const report = sfNode('div', { id: 'tbreport', class: 'stack', 'aria-live': 'polite' });
  const body = () => ({ host, tool: e.id, method: method.value || null, exposure: exposure.value || null, bind: bind.value.trim() || null, allow_from: allow.value.trim() || null,
    inputs: Object.fromEntries(inputs.map(([i, el]) => [i.name, el.value.trim()])) });
  const preview = button('Show the plan and its report', () => tbDo(async () => {
    const pv = await (await postJSON('/api/toolbox/preview', body())).json();
    report.replaceChildren(sfNode('p', {}, sfNode('b', {}, 'Method: '), pv.why),
      sfNode('ul', {}, pv.report.map((x) => sfNode('li', { class: tbLevel(x.level === 'note' ? 'warn' : x.level) }, x.text))),
      sfNode('p', { class: 'muted' }, `Steps: ${pv.tasks.map((t) => t.type).join(', ')}. Data it keeps: ${(pv.made.data || []).join(', ') || 'none'}.`));
  }), 'btn');
  const stage = button('Save as a change plan', () => tbDo(async () => {
    let accept = false;
    if (e.trust === 'unsigned') {
      accept = await confirmDialog({ title: `Accept the unsigned entry ${e.name} for ${host}?`, danger: true, confirm: 'Accept it for this host',
        body: 'Nobody signed this entry. Accepting it vouches for every command it leads to on this host, as root. Sign it with an operator key instead where you can.' });
      if (!accept) return;                             // cancelled: nothing is sent
    }
    const got = await (await postJSON('/api/toolbox/stage', { ...body(), accept_unsigned: accept })).json();
    tbStaged(got, `${e.name} on ${host}`);
    loadToolbox();
  }), 'btn pri');
  return sfNode('form', { class: 'stack', id: 'tbinstall', onsubmit: (ev) => ev.preventDefault() },
    sfNode('h4', {}, `Install on ${host}`),
    tbField('Method', method, 'Rootless container first, then the distribution package, then a binary checked by its SHA-256; a container of root or a compose stack last.'),
    tbField('Exposure', exposure, 'Loopback: only the host itself, reached through SSH or a reverse proxy. Management: one address of the host. Any: every network it is on.'),
    tbField('Address to bind to (management)', bind), tbField('Only these may reach it', allow, 'Addresses or ranges, comma separated: a firewall fence beside the install.'),
    inputs.map(([i, el]) => tbField(i.label, el)),
    sfNode('div', { class: 'row end' }, preview, stage), report);
}

async function tbToolView(id) {
  const box = sfNode('section', { id: 'tbtool', class: 'card stack', 'aria-labelledby': 'tbtooltitle' });
  let e;
  try { e = await getJSON(`/api/toolbox/catalog/${encodeURIComponent(id)}`); } catch (err) { box.append(sfNode('p', { class: 'st-failed' }, err.message)); return box; }
  const headBtns = [button('Back to the catalog', () => { TB.tool = null; routeSync(); loadToolbox(); }, 'btn ghost sm')];
  if (TB.may && e.source === 'custom' && e.trust === 'unsigned') {
    headBtns.push(button('Add signature…', () => tbDo(() => tbSignCustomDialog(e.id, e.sign)), 'btn sm'));
  }
  if ((typeof can !== 'function' || can('security.manage')) && TB.tiles && TB.tiles[`tool:${e.id}`]) {
    headBtns.push(button('Add to security dashboard', () => tbDo(() => tbAddDashTile(e.id, e.name)), 'btn ghost sm'));
  }
  box.append(sfNode('div', { class: 'row wrap' }, sfNode('h3', { id: 'tbtooltitle' }, e.name), ...headBtns),
    sfNode('p', {}, e.summary),
    sfNode('p', { class: 'muted small' }, `Licence: ${e.license || 'not stated'}. `,
      (e.labels || []).filter((l) => ['source-available', 'non-commercial'].includes(l.label)).map((l) => sfNode('span', { class: 'st-warn' }, `This tool ${l.means}. `)),
      'It is made and licensed by its own authors, not by the makers of this app, and its own licence applies. A signed catalog entry proves the entry is intact, not that the tool is endorsed.'),
    sfNode('p', { class: 'muted' }, `${e.category} · entry revision ${e.revision}${e.app_version ? ` · ${e.app_version}` : ''} · `, sfNode('span', { class: tbLevel(e.trust === 'refused' ? 'crit' : e.trust === 'unsigned' ? 'warn' : 'ok') }, TB_TRUST[e.trust] || e.trust),
      ` · ${e.lab} · shown as ${e.gui_level}`),
    sfNode('p', { class: 'muted' }, e.trust_why),
    e.risks.length ? sfNode('ul', { class: 'tbrisks', 'aria-label': 'Risk labels' }, e.risks.map((r) => sfNode('li', { class: 'st-warn' }, sfNode('b', {}, `! ${r.title}: `), `${r.means}. ${r.mitigation}.`))) : null,
    e.notes ? sfNode('p', {}, e.notes) : null);
  const host = S.host;
  if (!host) { box.append(sfNode('p', { class: 'muted' }, 'Choose a host at the top to see this tool there, or to install it.')); return box; }
  try {
    const st = await getJSON(`/api/toolbox/installed/${encodeURIComponent(host)}/${encodeURIComponent(id)}/status`);
    box.append(sfNode('h4', {}, `On ${host}`), tbTiles(st.status), ...tbLinks(st.links));
    const peers = tbPeers(st.status);
    if (peers) box.append(peers);
    if (st.actions.length) box.append(sfNode('div', { class: 'row wrap', 'aria-label': 'Actions' }, st.actions.map((a) => button(a.label, () => tbDo(() => tbAction(host, id, a)), 'btn ghost sm'))));
    if (st.install && st.install.managed_by === 'storageforge' && !['removed', 'remove-staged'].includes(st.install.status)) {
      box.append(button(`Remove from ${host}, keeping its data`, () => tbDo(async () => {
        const data = (st.install.params.data || []);
        if (!(await confirmDialog({ title: `Remove ${e.name} from ${host}?`, confirm: 'Save the plan', body: 'This saves a change plan that stops it and takes away what its install made. Its data stays where it is.',
          items: data.length ? data.map((d) => `kept: ${d}`) : ['it kept no data folders'] }))) return;
        const got = await (await postJSON('/api/toolbox/stage', { host, tool: id, action: 'remove' })).json();
        tbStaged(got, `Removing ${e.name} from ${host}`);
        loadToolbox();
      }), 'btn ghost sm danger'));
    }
  } catch (err) { box.append(sfNode('p', { class: 'st-failed' }, err.message)); }
  try {
    const ov = await getJSON(`/api/toolbox/overrides/${encodeURIComponent(host)}/${encodeURIComponent(id)}`);
    const ovArea = sfNode('textarea', { id: 'tbovyaml', rows: 5, spellcheck: false, placeholder: 'ports:\n  3001: 3911\n' });
    ovArea.value = ov.override ? (ov.override.text || '') : '';
    const canOv = typeof can === 'function' ? can('plans.edit') : true;
    const ovBox = sfNode('details', { id: 'tboverride' },
      sfNode('summary', {}, `Host override for ${host}${ov.override ? ' (active)' : ''}`),
      sfNode('p', { class: 'muted' }, `Allowed keys: ${(ov.keys || []).join(', ')}. Kept separate from the catalog entry across catalog updates. Clear the text and save to remove it.`),
      tbField('Override YAML', ovArea),
      canOv ? button('Save override', () => tbDo(async () => {
        const got = await (await api(`/api/toolbox/overrides/${encodeURIComponent(host)}/${encodeURIComponent(id)}`, {
          method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ yaml: ovArea.value }),
        })).json();
        tbMsg(got.override ? `Saved override for ${id} on ${host}.` : `Cleared override for ${id} on ${host}.`, true);
        loadToolbox();
      }), 'btn sm') : null);
    box.append(ovBox);
  } catch (_) {}
  if (e.trust !== 'refused') box.append(tbInstallForm(e, host));
  return box;
}

function tbCatalogList() {
  const cats = {};
  for (const e of TB.cat.entries) (cats[e.category || 'unreadable'] ||= []).push(e);
  const hasRel = !!(TB.cat.official && TB.cat.official.has_release_key);
  const updCtrl = TB.may ? sfNode('div', { class: 'row wrap' },
    hasRel
      ? button('Install catalog update…', () => tbDo(() => tbCatalogUpdateDialog()), 'btn ghost sm')
      : sfNode('button', { type: 'button', class: 'btn ghost sm', disabled: true, title: TB.cat.official.why || 'No release key is configured' }, 'Install catalog update…'),
    !hasRel ? sfNode('span', { class: 'muted small' }, `Updates disabled: ${TB.cat.official.why || 'no release key in this build'}.`) : null) : null;
  return sfNode('section', { id: 'tbcatalog', 'aria-labelledby': 'tbcattitle' }, sfNode('h3', { id: 'tbcattitle' }, 'Catalog'),
    sfNode('p', { class: 'muted' }, `The official catalog: ${TB.cat.official.why}.`),
    updCtrl,
    Object.entries(cats).map(([c, es]) => sfNode('div', {}, sfNode('h4', {}, c),
      sfNode('ul', { class: 'list' }, es.map((e) => sfNode('li', { 'data-tool': e.id },
        sfNode('b', {}, e.name), sfNode('span', { class: 'm' }, ` · ${e.summary}`),
        sfNode('span', { class: `m ${tbLevel(e.trust === 'refused' ? 'crit' : e.trust === 'unsigned' ? 'warn' : 'ok')}` }, ` · ${TB_TRUST[e.trust] || e.trust}`),
        sfNode('span', { class: 'm' }, ` · ${e.lab} · ${e.gui_level}${e.risks.length ? ` · ${e.risks.map((r) => r.title).join(', ')}` : ''}`),
        ' ', button('Open', () => tbOpen(e.id), 'btn ghost sm')))))));
}

function tbEditor() {
  const area = sfNode('textarea', { id: 'tbyaml', rows: 16, spellcheck: false, 'aria-describedby': 'tbedhint',
    placeholder: 'format: 1\nid: my-tool\nrevision: 1\nname: My tool\ncategory: monitoring\nsummary: What it does.\ninstall:\n  methods:\n    - kind: container\n      image: docker.io/me/tool:1.0@sha256:…' });
  const sig = sfNode('textarea', { id: 'tbsig', rows: 6, spellcheck: false, placeholder: '-----BEGIN SSH SIGNATURE-----' });
  const host = sfNode('input', { id: 'tbdryhost', autocomplete: 'off', spellcheck: false, value: S.host || '', placeholder: 'host for the dry run' });
  const out = sfNode('div', { id: 'tbedout', class: 'stack', 'aria-live': 'polite' });
  const validate = button('Check it', () => tbDo(async () => {
    const v = await (await postJSON('/api/toolbox/catalog/validate', { yaml: area.value, signature: sig.value })).json();
    out.replaceChildren(v.ok ? sfNode('p', { class: 'st-ok' }, '✓ The entry passes the schema.') : sfNode('ul', {}, v.problems.map((p) => sfNode('li', { class: 'st-failed' }, `✕ ${p}`))),
      (v.risks || []).length ? sfNode('p', { class: 'st-warn' }, `Risk labels: ${v.risks.map((r) => r.title).join(', ')}.`) : null,
      v.sign ? sfNode('p', {}, 'Sign it on your own machine, where your key is: save the text exactly as checked (the button below), then run ', sfNode('code', {}, v.sign)) : null,
      v.ok ? button('Save the text as a file', () => { const a = sfNode('a', { href: URL.createObjectURL(new Blob([v.text], { type: 'text/yaml' })), download: `${(/^id:\s*(\S+)/m.exec(v.text) || [])[1] || 'entry'}.yaml` }); a.click(); URL.revokeObjectURL(a.href); }, 'btn ghost sm') : null,
      sfNode('p', { class: tbLevel(v.signature.state === 'operator-signed' ? 'ok' : v.signature.state === 'refused' ? 'crit' : 'warn') }, `Signature: ${v.signature.why}.`),
      sfNode('p', { class: 'muted' }, `SHA-256 of the text: ${v.sha256}`));
  }), 'btn');
  const dry = button('Dry run on the host', () => tbDo(async () => {
    const pv = await (await postJSON('/api/toolbox/preview', { yaml: area.value, host: host.value.trim() })).json();
    out.replaceChildren(sfNode('p', {}, sfNode('b', {}, 'Method: '), pv.why), sfNode('ul', {}, pv.report.map((x) => sfNode('li', { class: tbLevel(x.level === 'note' ? 'warn' : x.level) }, x.text))),
      sfNode('p', { class: 'muted' }, `Steps it would save: ${pv.tasks.map((t) => t.type).join(', ')}. Nothing was saved.`));
  }), 'btn');
  const save = button('Save the entry', () => tbDo(async () => {
    const got = await (await postJSON('/api/toolbox/catalog/custom', { yaml: area.value, signature: sig.value })).json();
    tbMsg(`${got.id} is saved: ${got.why}.`, got.state === 'operator-signed');
    loadToolbox();
  }), 'btn pri');
  return sfNode('details', { id: 'tbcustom' }, sfNode('summary', {}, 'Custom entries'),
    sfNode('p', { class: 'muted', id: 'tbedhint' }, 'An entry of your own, in the same YAML as the catalog. It is root on the host by another name, so saving or signing one takes the permission to run commands as root. The controller never holds your private key: you sign on your machine and paste the signature here.'),
    tbField('Entry', area), tbField('Signature (optional)', sig, 'What ssh-keygen -Y sign wrote into the .sig file.'), tbField('Host for the dry run', host),
    sfNode('div', { class: 'row end' }, validate, dry, TB.may ? save : null), out,
    (TB.cat.entries.filter((e) => e.source === 'custom')).length ? sfNode('ul', { class: 'list' }, TB.cat.entries.filter((e) => e.source === 'custom').map((e) => sfNode('li', {},
      sfNode('b', {}, e.id), sfNode('span', { class: 'm' }, ` · ${TB_TRUST[e.trust] || e.trust}`),
      TB.may && e.trust === 'unsigned' ? button('Add signature…', () => tbDo(() => tbSignCustomDialog(e.id)), 'btn ghost sm') : null,
      TB.may ? button('Remove', () => tbDo(async () => {
        if (!(await confirmDialog({ title: `Remove the custom entry ${e.id}?`, danger: true, confirm: 'Remove', body: 'Tools installed from it stay on their hosts; plans that name it are refused until it is back.' }))) return;
        await api(`/api/toolbox/catalog/custom/${encodeURIComponent(e.id)}`, { method: 'DELETE' });
        tbMsg(`Removed ${e.id}.`, true);
        loadToolbox();
      }), 'btn ghost sm danger') : null))) : null);
}

async function tbSigners() {
  const box = sfNode('details', { id: 'tbsigners' }, sfNode('summary', {}, 'Operator keys'));
  if (!TB.may) return null;
  const got = await getJSON('/api/toolbox/signers');
  box.append(sfNode('p', { class: 'muted' }, `Public keys whose signature makes a custom entry signed, in the namespace ${got.namespace}. Only the public half is kept here.`),
    got.signers.length ? sfNode('ul', { class: 'list' }, got.signers.map((s) => sfNode('li', {}, sfNode('b', {}, s.name), sfNode('span', { class: 'm' }, ` · ${s.fingerprint} · added by ${s.added_by} `), timeEl(s.added_at),
      button('Remove', () => tbDo(async () => {
        if (!(await confirmDialog({ title: `Remove the key ${s.name}?`, danger: true, confirm: 'Remove', body: 'Entries it signed are refused until someone signs them again.' }))) return;
        await api(`/api/toolbox/signers/${encodeURIComponent(s.name)}`, { method: 'DELETE' });
        loadToolbox();
      }), 'btn ghost sm danger')))) : sfNode('p', { class: 'muted' }, 'No operator key yet.'),
    button('Add a key', () => tbDo(async () => {
      const v = await formDialog({ title: 'Add an operator key', body: 'The public key only: the line in your id_ed25519.pub. The private key stays on your machine.', confirm: 'Add it',
        fields: [{ name: 'name', label: 'Name', required: true, placeholder: 'alice' }, { name: 'public_key', label: 'Public key', required: true, placeholder: 'ssh-ed25519 AAAA…' }] });
      if (!v) return;                                  // cancelled
      await postJSON('/api/toolbox/signers', v);
      tbMsg(`Added the key ${v.name}.`, true);
      loadToolbox();
    }), 'btn ghost sm'));
  return box;
}

function tbBundles(bundles) {
  const host = S.host;
  const out = sfNode('div', { id: 'tbbundlereport', class: 'stack', 'aria-live': 'polite' });
  const list = (bundles || []).map((b) => sfNode('li', { 'data-bundle': b.id },
    sfNode('b', {}, b.name), sfNode('span', { class: 'm' }, ` · ${b.summary} (${b.entries.join(' -> ')})`),
    host ? sfNode('span', { class: 'row wrap' },
      button('Preview bundle', () => tbDo(async () => {
        const pv = await (await postJSON('/api/toolbox/bundles/preview', { host, bundle_id: b.id })).json();
        out.replaceChildren(
          sfNode('p', {}, sfNode('b', {}, `${pv.name} on ${pv.host}: `), `order ${pv.order.join(' -> ')}`),
          sfNode('ul', {}, pv.report.map((x) => sfNode('li', { class: tbLevel(x.level === 'note' ? 'warn' : x.level) }, x.text))),
          sfNode('p', { class: 'muted' }, `Steps (${pv.tasks.length}): ${pv.tasks.map((t) => t.type).join(', ')}.`));
      }), 'btn ghost sm'),
      button('Stage bundle', () => tbDo(async () => {
        if (!(await confirmDialog({ title: `Stage bundle ${b.name} on ${host}?`, confirm: 'Save as one plan',
          body: `Stages ${b.entries.join(', ')} in dependency order as a single change plan. Nothing runs until you deploy it from Changes.` }))) return;
        const got = await (await postJSON('/api/toolbox/bundles/stage', { host, bundle_id: b.id })).json();
        tbStaged(got, `Bundle ${got.name} on ${got.host}`);
        loadToolbox();
      }), 'btn sm pri'),
      button('Stage bundle removal', () => tbDo(async () => {
        if (!(await confirmDialog({ title: `Remove bundle ${b.name} from ${host}?`, danger: true, confirm: 'Save removal plan',
          body: 'Removes tools from this bundle in reverse order as one change plan. Their data folders stay where they are.' }))) return;
        const got = await (await postJSON('/api/toolbox/bundles/remove', { host, bundle_id: b.id })).json();
        tbStaged(got, `Removing ${b.name} from ${got.host}`);
        loadToolbox();
      }), 'btn ghost sm danger')) : null));
  return sfNode('details', { id: 'tbbundles' }, sfNode('summary', {}, 'Bundles'),
    sfNode('p', { class: 'muted' }, host ? `Stage a curated multi-tool bundle on ${host} as one ordered change plan with port-collision checks and whole-bundle rollback.` : 'Choose a host at the top to preview or stage a bundle.'),
    sfNode('ul', { class: 'list' }, list), out);
}

function tbProfiles(profiles) {
  const host = S.host;
  const roles = (profiles && profiles.roles) || [];
  const box = sfNode('details', { id: 'tbprofiles' }, sfNode('summary', {}, 'Role profiles'));
  if (!host) {
    box.append(sfNode('p', { class: 'muted' }, 'Choose a host at the top to assign its role profile and per-host tool exclusions.'),
      sfNode('ul', { class: 'list' }, roles.map((r) => sfNode('li', {}, sfNode('b', {}, r.label), sfNode('span', { class: 'm' }, ` · ${r.tools.join(', ')}`)))));
    return box;
  }
  const cur = ((profiles && profiles.hosts) || []).find((h) => h.host === host);
  const pick = sfNode('select', { id: 'tbrolepick', 'aria-label': 'Host role' }, roles.map((r) => {
    const o = sfNode('option', { value: r.role }, `${r.label} (${r.role})`);
    if (cur && cur.role === r.role) o.selected = true;
    return o;
  }));
  const exBox = sfNode('div', { class: 'row wrap', id: 'tbroleexcl' });
  const drawChecks = () => {
    const rdef = roles.find((r) => r.role === pick.value) || { tools: [] };
    const ex = new Set(cur && cur.role === pick.value ? cur.excluded : []);
    exBox.replaceChildren(...rdef.tools.map((t) => {
      const cb = sfNode('input', { type: 'checkbox', value: t });
      cb.checked = !ex.has(t);
      return sfNode('label', { class: 'row' }, cb, t);
    }));
  };
  pick.addEventListener('change', drawChecks);
  drawChecks();
  box.append(sfNode('p', { class: 'muted' }, `Assign a default role to ${host} and uncheck any tool to exclude for this host alone.`),
    sfNode('div', { class: 'row wrap' }, tbField('Role', pick)), exBox,
    sfNode('div', { class: 'row wrap' },
      button('Save role', () => tbDo(async () => {
        const excluded = [...exBox.querySelectorAll('input[type="checkbox"]')].filter((c) => !c.checked).map((c) => c.value);
        const got = await (await api(`/api/toolbox/profiles/host/${encodeURIComponent(host)}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ role: pick.value, excluded }) })).json();
        tbMsg(`Saved role ${got.role} for ${got.host} (${got.tools.length} tool(s) active).`, true);
        loadToolbox();
      }), 'btn'),
      cur ? button(`Stage ${cur.role} tools`, () => tbDo(async () => {
        const got = await (await postJSON(`/api/toolbox/profiles/host/${encodeURIComponent(host)}/stage`, {})).json();
        tbStaged(got, `Role ${cur.role} on ${got.host}`);
        loadToolbox();
      }), 'btn pri') : null));
  return box;
}

function tbDashboardTile(summary) {
  const box = sfNode('section', { id: 'tbdash', class: 'card stack', 'aria-labelledby': 'tbdashtitle' },
    sfNode('div', { class: 'row' }, sfNode('h3', { id: 'tbdashtitle' }, 'Tool dashboard'),
      sfNode('a', { href: '/security#/dash', class: 'btn ghost sm' }, 'Open dashboard grid')));
  if (!summary || summary.none) {
    box.append(sfNode('p', { class: 'muted' }, (summary && summary.none) || 'No Toolbox tools measured yet. Tool tiles also join the Security Dashboard grid.'));
    return box;
  }
  if (summary.stats) box.append(sfNode('div', { class: 'stat-row' }, summary.stats.map((s) => sfNode('div', { class: 'stat' }, sfNode('b', {}, String(s.value)), sfNode('span', { class: 'muted' }, s.label)))));
  if ((summary.rows || []).length) box.append(sfNode('ul', { class: 'list' }, summary.rows.map((r) => sfNode('li', {}, sfNode('b', {}, r.label), sfNode('span', { class: 'm' }, ` · ${r.value}${r.host ? ` · ${r.host}` : ''}`)))));
  return box;
}

function tbUpdates(upd) {
  const items = (upd && upd.updates) || [];
  const cve = (upd && upd.cve) || {};
  const shown = S.host ? items.filter((u) => u.host === S.host) : items;
  const cveHosts = S.host ? (cve.hosts || []).filter((h) => h.host === S.host) : (cve.hosts || []);
  const box = sfNode('details', { id: 'tbupdates' },
    sfNode('summary', {}, `Updates & CVEs (${shown.length} update${shown.length === 1 ? '' : 's'}${cve.images_scanned ? ` · ${cve.fixable_critical || 0} crit / ${cve.fixable_high || 0} high fixable` : ''})`));
  if (shown.length) {
    box.append(sfNode('ul', { class: 'list' }, shown.map((u) => {
      const cls = u.state === 'refused' || u.state === 'gone' ? 'st-failed' : 'st-warn';
      const cveTxt = u.cve ? ` · CVE delta: ${u.cve.summary || JSON.stringify(u.cve)}` : '';
      return sfNode('li', {}, sfNode('b', {}, `${u.tool} on ${u.host}`), ' ', sfNode('span', { class: cls }, u.state),
        sfNode('span', { class: 'm' }, ` · ${u.why}${u.app_version ? ` (${u.app_version})` : ''}${cveTxt}`),
        ' ', button('Open', () => tbOpen(u.tool, u.host), 'btn ghost sm'));
    })));
  } else {
    box.append(sfNode('p', { class: 'muted' }, 'All staged tools match the current catalog revision.'));
  }
  if (cveHosts.length) {
    box.append(sfNode('h4', {}, 'Container image scans (Trivy / Grype)'),
      sfNode('ul', { class: 'list' }, cveHosts.map((h) => sfNode('li', {},
        sfNode('b', {}, h.host), sfNode('span', { class: 'm' }, ` · ${h.images} image(s) · ${h.fixable_critical} fixable critical, ${h.fixable_high} fixable high`)))));
  }
  return box;
}

function tbExposure(exp) {
  if (!exp) return null;
  const rows = S.host ? (exp.exposure || []).filter((x) => x.host === S.host) : (exp.exposure || []);
  const wider = rows.filter((x) => x.wider_than_staged).length;
  const box = sfNode('details', { id: 'tbexposure' },
    sfNode('summary', {}, `Exposure (${rows.length} tool${rows.length === 1 ? '' : 's'}${wider ? ` · ${wider} wider than staged` : ''})`));
  if (!rows.length) {
    box.append(sfNode('p', { class: 'muted' }, 'No managed tool exposure data yet.'));
    return box;
  }
  box.append(sfNode('ul', { class: 'list' }, rows.map((x) => {
    const ls = (x.listening || []).map((l) => `${l.addr}:${l.port}/${l.proto}${l.scope ? ` (${l.scope})` : ''}`).join(', ') || (x.read ? 'none seen' : 'not read yet');
    return sfNode('li', {}, sfNode('b', {}, `${x.tool} on ${x.host}`),
      sfNode('span', { class: 'm' }, ` · staged ${x.staged} · listening: ${ls}`),
      x.wider_than_staged ? sfNode('span', { class: 'st-warn' }, ' · ! wider than staged') : null,
      ' ', button('Open', () => tbOpen(x.tool, x.host), 'btn ghost sm'));
  })));
  return box;
}

async function loadToolbox() {
  const fresh = latest('toolbox');
  const box = $('#toolboxbox');
  try {
    const dashUrl = `/api/toolbox/dash/tile/toolbox${S.host ? `?host=${encodeURIComponent(S.host)}` : ''}`;
    const mayExp = typeof can !== 'function' || can('security.view');
    const [cat, inst, bund, prof, summary, upd, exp, dashTiles] = await Promise.all([
      getJSON('/api/toolbox/catalog'),
      getJSON('/api/toolbox/installed'),
      getJSON('/api/toolbox/bundles'),
      getJSON('/api/toolbox/profiles'),
      getJSON(dashUrl),
      getJSON('/api/toolbox/updates').catch(() => null),
      mayExp ? getJSON('/api/toolbox/exposure').catch(() => null) : Promise.resolve(null),
      getJSON('/api/toolbox/dash/tiles').catch(() => null),
    ]);
    if (!fresh()) return;
    TB.cat = cat; TB.inst = inst; TB.may = cat.may_write; TB.tiles = (dashTiles && dashTiles.tiles) || {};
    const hosts = {};
    for (const i of inst.installs) (hosts[i.host] ||= new Map()).set(i.tool, { tool: i.tool });
    for (const s of inst.status) (hosts[s.host] ||= new Map()).set(s.tool, { tool: s.tool });
    const shown = S.host ? [S.host] : Object.keys(hosts).sort();
    const parts = [];
    if (TB.tool) parts.push(await tbToolView(TB.tool));
    if (!fresh()) return;
    parts.push(tbDashboardTile(summary));
    parts.push(sfNode('section', { id: 'tbhosts', 'aria-labelledby': 'tbhoststitle' }, sfNode('h3', { id: 'tbhoststitle' }, 'Hosts'),
      shown.length ? sfNode('ul', { class: 'tbcards' }, shown.map((h) => tbHostCard(h, [...(hosts[h] || new Map()).values()])))
        : sfNode('p', { class: 'muted' }, 'No tool from the catalog is installed or found on any host yet. Open one below to install it.')));
    if (upd) parts.push(tbUpdates(upd));
    const expEl = tbExposure(exp);
    if (expEl) parts.push(expEl);
    parts.push(tbBundles(bund.bundles), tbProfiles(prof), tbCatalogList(), tbEditor());
    const signers = await tbSigners();
    if (!fresh()) return;
    if (signers) parts.push(signers);
    const open = [...box.querySelectorAll('details[open]')].map((d) => d.id).filter(Boolean);
    box.replaceChildren(...parts);
    for (const id of open) { const d = document.getElementById(id); if (d) d.open = true; }
  } catch (err) { if (fresh()) tbMsg(err.message, false); }
}

$('#host').addEventListener('change', () => { if (curTab() === 'toolbox' || (curTab() === 'infra' && typeof INF !== 'undefined' && INF.view === 'toolbox')) loadToolbox(); });      // the cards and the open tool follow the host picker
