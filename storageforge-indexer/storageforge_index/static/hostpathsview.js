/* A host's paths (hostpaths.py): the addresses it is reached at, in the order a connection tries them, with when each last worked
   or failed and why, and which one the last scan used. An admin (access.manage) adds, removes, moves up and tests a path; each is
   audited on the server. The host menu of the topology opens it. Every string from the server is set as text. Loaded after kernel.js. */
function sfPathWhen(ts) { return ts ? fmtTime(ts) : 'never'; }

async function openHostPaths(host) {
  const base = `/api/hosts/${encodeURIComponent(host)}/paths`;
  const id = `sf-dlg-${++sfSeq}`;
  const admin = typeof can === 'function' && can('access.manage');
  const body = sfNode('div', { class: 'sf-paths' });
  const close = sfNode('button', { type: 'submit', class: 'sf-btn pri' }, 'Close');
  const form = sfNode('form', { method: 'dialog' }, sfNode('h2', { id }, `How ${host} is reached`),
    sfNode('p', { class: 'muted' }, 'Tried in this order. The next is tried only when a connection cannot be made; a host key that does not match, '
      + 'or a refused login, stops there. A path that just failed waits at the end for a while. Every path checks the host key pinned for its own address.'),
    body, sfNode('div', { class: 'sf-actions' }, close));
  const dlg = sfModal(form, id);
  form.addEventListener('submit', (ev) => { ev.preventDefault(); dlg.close(); });

  const act = async (fn) => { try { await fn(); } catch (err) { notify(err.message, 'error'); } await draw(); };
  async function draw() {
    let got;
    try { got = await getJSON(base); } catch (err) { body.replaceChildren(sfNode('p', { class: 'sf-err' }, err.message)); return; }
    // its own address takes a place in the order too, so moving one path never drops it behind the rest
    const movable = got.paths.filter((p) => p.kind !== 'sfnet' && (p.own || p.path_id));
    const order = (ids) => api(`${base}/order`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ order: ids }) });
    const move = (p, by) => act(async () => {
      const ids = movable.map((x) => (x.own ? `${x.address}:${x.port}` : x.path_id));
      const i = movable.indexOf(p), j = i + by;
      if (j < 0 || j >= ids.length) return;
      [ids[i], ids[j]] = [ids[j], ids[i]];
      await order(ids);
    });
    const rows = got.paths.map((p) => {
      const state = [p.own ? 'its own address' : p.kind === 'sfnet' ? 'from the network' : p.source,
        !p.verified ? 'untested: not used' : !p.usable ? 'not used now' : '', p.cooling ? 'failed lately: tried last' : '',
        p.last_scan ? 'the last scan used it' : ''].filter(Boolean).join(' · ');
      const editable = admin && p.path_id && !p.own && p.kind !== 'sfnet';
      const arrows = admin && movable.includes(p) ? [
        sfNode('button', { type: 'button', class: 'sf-btn ghost', title: 'Earlier', onclick: () => move(p, -1) }, '↑'),
        sfNode('button', { type: 'button', class: 'sf-btn ghost', title: 'Later', onclick: () => move(p, 1) }, '↓')] : [];
      return sfNode('tr', {},
        sfNode('td', {}, p.label), sfNode('td', { class: 'mono' }, `${p.address}:${p.port}`), sfNode('td', {}, state),
        sfNode('td', {}, sfPathWhen(p.last_ok_at)),
        sfNode('td', {}, p.last_fail_at ? `${sfPathWhen(p.last_fail_at)}: ${p.last_fail || ''}` : '—'),
        sfNode('td', {}, arrows.concat(editable ? [
          sfNode('button', { type: 'button', class: 'sf-btn', onclick: (ev) => act(async () => {
            const r = await (await api(`${base}/${p.path_id}/test`, { method: 'POST', busy: ev.currentTarget })).json();
            notify(r.ok ? `${p.address}: the pinned host key answered; this path is used from now on` : `${p.address}: ${r.error}`, r.ok ? 'info' : 'error');
          }) }, 'Test'),
          sfNode('button', { type: 'button', class: 'sf-btn danger', onclick: () => act(async () => {
            if (!await confirmDialog({ title: `Remove ${p.address} from ${host}?`, body: 'Connections no longer try it.', confirm: 'Remove', danger: true })) return;
            await api(`${base}/${p.path_id}`, { method: 'DELETE' });
          }) }, 'Remove')] : [])));
    });
    const add = async (address = '') => act(async () => {
      const f = await formDialog({ title: `Add a path to ${host}`, body: 'It is used only after a test logs in there and finds the host key pinned for this host.',
        fields: [{ name: 'address', label: 'Address', value: address, required: true, placeholder: '100.64.1.2' },
                 { name: 'port', label: 'SSH port', value: '', placeholder: 'the host’s own', inputmode: 'numeric' }], confirm: 'Add' });
      if (!f) return;
      await postJSON(base, { address: f.address, port: f.port ? Number(f.port) : null });
    });
    body.replaceChildren(
      got.require_sfnet ? sfNode('p', { class: 'sf-err' }, 'Reached over the storage network only: no other path is tried.') : null,
      !got.pinned ? sfNode('p', { class: 'muted' }, 'No host key is pinned yet: only its own address is used until a scan pins one.') : null,
      sfNode('table', { class: 'sf-table' }, sfNode('thead', {}, sfNode('tr', {}, ['Path', 'Address', 'State', 'Last worked', 'Last failed', ''].map((h) => sfNode('th', {}, h)))),
        sfNode('tbody', {}, rows)),
      got.candidates.length ? sfNode('div', {}, sfNode('h3', {}, 'Seen on the host'),
        sfNode('p', { class: 'muted' }, 'Addresses its last scan found on its interfaces. Add one, then test it.'),
        sfNode('ul', {}, got.candidates.map((c) => sfNode('li', {}, `${c.label} ${c.address} on ${c.interface} `,
          admin ? sfNode('button', { type: 'button', class: 'sf-btn ghost', onclick: () => add(c.address) }, 'Add') : null)))) : null,
      admin ? sfNode('div', { class: 'sf-actions' }, sfNode('button', { type: 'button', class: 'sf-btn', onclick: () => add() }, 'Add a path…'),
        got.paths.some((p) => p.position != null) ? sfNode('button', { type: 'button', class: 'sf-btn ghost', onclick: () => act(() => order([])) }, 'Default order') : null) : null);
  }
  await draw();
}
