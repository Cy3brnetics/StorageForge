'use strict';
/* Operator devices on the private network (sfnetdevices.py), a section of its Network tab: each person's laptop or phone, its two
   paths (A and B, each through its own access hub), the handshake each hub last read, enrol, revoke, the profile of a path, and the plan.
   Listing takes security.view; everything else takes sfnet.devices and a fresh second factor. A profile carries the pair's preshared
   key: it is shown once, in a dialog, and kept nowhere on the page. Loaded after sfnetview.js, whose helpers it uses. */

function sfdPath(p) {
  const shake = p.handshake ? sfNode('span', { class: Date.now() / 1000 - p.handshake <= 600 ? 'st-ok' : 'muted' }, 'handshake ', timeEl(p.handshake))
    : sfNode('span', { class: 'muted' }, 'no handshake yet');
  const prof = !p.psk ? sfNode('span', { class: 'st-warn' }, 'no preshared key yet: save the device plan')
    : p.pair_ok ? sfNode('span', { class: 'st-ok' }, 'profile given out with the current key')
      : sfNode('span', { class: 'st-warn' }, p.profile_at ? 'the key changed since the profile was given out' : 'profile not given out yet');
  return sfNode('span', { class: 'stack' }, sfNode('span', {}, `${p.hub} · ${p.address}`), shake, prof);
}

/* The profile of one path, once: its text, its QR code, and a button that saves it as a file. Nothing of it stays after the dialog. */
function sfdShowProfile(r) {
  const id = `sfd-profile-${Date.now()}`;
  const save = sfNode('button', { type: 'button', class: 'sf-btn' }, 'Save as a file');
  save.addEventListener('click', () => {
    const a = sfNode('a', { href: URL.createObjectURL(new Blob([r.config], { type: 'text/plain' })), download: r.filename });
    document.body.append(a); a.click(); a.remove();
  });
  const close = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Done');
  const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, `Profile: ${r.filename}`),
    sfNode('p', { class: 'muted' }, `Through ${r.hub}. It holds this path's preshared key and is shown once: save it or scan it now. Import it into WireGuard on the device (wg-quick, or the app).`),
    r.qr_svg ? sfNode('img', { alt: `QR code of the profile ${r.filename}`, width: '240', height: '240', src: `data:image/svg+xml;utf8,${encodeURIComponent(r.qr_svg)}` }) : null,
    sfNode('pre', { class: 'mono small' }, r.config),
    sfNode('div', { class: 'sf-actions' }, save, close));
  const dlg = sfModal(form, id);
  dlg.addEventListener('close', () => { form.replaceChildren(); });
}

function sfdRow(d, mayEdit) {
  const acts = sfNode('span', { class: 'row wrap' });
  if (!d.revoked && mayEdit && d.username === (typeof sfUserName === 'string' ? sfUserName : '')) {
    for (const side of ['a', 'b']) {
      acts.append(sfnAct(`Profile ${side.toUpperCase()}`, `The profile of path ${side.toUpperCase()}, with its preshared key, shown once`, async () => {
        const r = await (await postJSON(`/api/sfnet/devices/${d.id}/profile`, { side })).json();
        sfdShowProfile(r);
      }));
    }
  }
  if (!d.revoked && mayEdit) {
    acts.append(sfnAct('Revoke', `Take ${d.name} off its hubs at the next device plan`, async () => {
      const yes = await confirmDialog({ title: `Revoke ${d.name}?`, confirm: 'Revoke', danger: true,
        body: 'The next device plan takes it off both hubs and its addresses out of every member\'s rules. Its addresses are never given to another device.' });
      if (!yes) return false;
      await postJSON(`/api/sfnet/devices/${d.id}/revoke`, {});
    }));
  }
  const off = d.suspended ? sfNode('span', { class: 'st-warn', title: 'It comes off its hubs at the next device plan, and is back with the account' }, `not in use: ${d.suspended}`) : null;
  return [d.name, d.username, d.revoked ? sfNode('span', { class: 'muted' }, 'revoked') : (off || sfdPath(d.paths.a)), d.revoked || off ? '' : sfdPath(d.paths.b),
    d.key_made_here ? sfNode('span', { class: 'st-warn' }, 'made here (a recorded exception)') : 'made on the device', acts];
}

function sfdAdd(net) {
  const hubs = net.members.filter((m) => m.state === 'ok' && !m.link && m.endpoint).map((m) => m.host);
  return sfnAct('Enrol a device', 'A laptop or phone of yours, for administration over the private network', async () => {
    const f = await formDialog({ title: 'Enrol an operator device',
      body: 'It gets two addresses, one through each access hub, and two profiles: if one hub is down, switch to the other profile.\n\n'
        + 'Make the key on the device (wg genkey | tee key | wg pubkey) and paste its public key. Leave it empty and tick the box to have it made here instead, which the crypto inventory records as an exception.',
      fields: [{ name: 'name', label: 'Device name', required: true, maxlength: 60, placeholder: 'laptop' },
        { name: 'hub_a', label: `Hub A (${hubs.join(', ') || 'no member can be one yet'})`, value: net.controller && !net.controller.link ? (net.controller.member || '') : '', maxlength: 253 },
        { name: 'hub_b', label: 'Hub B', required: true, maxlength: 253, value: hubs.find((h) => h !== (net.controller || {}).member) || '' },
        { name: 'public_key', label: 'Its public key', maxlength: 44, placeholder: 'from the device' },
        { name: 'make_key', type: 'checkbox', label: 'Make the key here instead' }],
      confirm: 'Enrol' });
    if (!f) return false;
    await postJSON('/api/sfnet/devices', { name: f.name, hub_a: f.hub_a || undefined, hub_b: f.hub_b, public_key: f.public_key || undefined, make_key: f.make_key === true });
    notify('Enrolled. Save the device plan, run it from Changes, then download each profile.');
  }, 'btn sm');
}

async function sfdSection(net) {
  if (!can('security.view')) return null;
  const box = sfNode('section', { id: 'sfd', class: 'stack', 'aria-labelledby': 'sfd-h' }, sfNode('h3', { id: 'sfd-h' }, 'Operator devices'),
    sfNode('p', { class: 'muted' }, 'People\'s laptops and phones, for administration only: each reaches the members\' SSH and administration panels through one of two access hubs, '
      + 'and nothing else on the network. Each path has its own preshared key, which only its profile carries.'));
  let d;
  try { d = await getJSON('/api/sfnet/devices'); } catch (err) { box.append(sfNode('p', { class: 'st-failed' }, sfnErr(err))); return box; }
  const mayEdit = can('sfnet.devices');
  if (!d.slice) { box.append(sfNode('p', { class: 'muted' }, 'This network\'s range is smaller than a /24: it has no room for operator devices.')); return box; }
  box.append(sfNode('p', { class: 'muted small' }, `Addresses from ${d.slice}. Ports reached: ${d.ports.join(', ')}, and each member's own SSH port.`));
  box.append(d.devices.length ? infTable(['Device', 'Person', 'Path A', 'Path B', 'Key', 'Actions'], d.devices.map((x) => sfdRow(x, mayEdit)))
    : sfNode('p', { class: 'muted' }, 'No operator device yet.'));
  if (mayEdit) {
    const out = sfNode('span', { id: 'sfd-plan-out', role: 'status' });
    const roll = sfNode('input', { id: 'sfd-rollback', type: 'number', min: 1, max: 9999, value: 10, inputmode: 'numeric' });
    const save = button('Save the device plan', async () => {
      try {
        const r = await (await postJSON('/api/sfnet/devices/plan', { rollback: roll.value })).json();
        if (!r.plan_id) { out.replaceChildren(sfNode('span', { class: 'st-ok' }, 'Every hub and member is as it should be.')); return; }
        out.replaceChildren(sfNode('span', {}, `Saved "${r.name}" with ${r.tasks} step${r.tasks === 1 ? '' : 's'}: run it from Changes. The hubs' rules undo themselves unless the run is confirmed. `),
          typeof loadChanges === 'function' ? button('Open it in Changes', () => { showTab('changes'); loadChanges(r.plan_id); }, 'btn sm') : '');
      } catch (err) { out.replaceChildren(sfNode('span', { class: 'st-failed' }, sfnErr(err))); }
    }, 'btn sm');
    box.append(sfNode('div', { class: 'row wrap' }, sfdAdd(net), sfNode('label', { for: 'sfd-rollback' }, 'Rollback (minutes) ', roll), save, out));
  }
  return box;
}
