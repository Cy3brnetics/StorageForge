/* The search-only page: accounts that may search files but not see hosts land here instead of the app. */
'use strict';
const $id = (id) => document.getElementById(id);
const size = (n) => (n == null ? '' : fmtBytes(n));        // the kernel's, like every page
async function call(path, opts) {         // the kernel's api(): a 401 ends the page, and an error carries the server's message
  return (await api(path, opts)).json().catch(() => ({}));
}
call('/api/search/hosts').then(({ hosts }) => $id('shost').append(...hosts.map((h) => new Option(h, h)))).catch(() => {});

$id('sform').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const rawLimit = parseInt(($id('slimit')?.value || '').trim(), 10);
  const limit = Number.isFinite(rawLimit) && rawLimit >= 1 && rawLimit <= 500 ? rawLimit : 200;
  const q = new URLSearchParams({ limit: String(limit) });
  const set = (k, id) => { const v = ($id(id)?.value || '').trim(); if (v) q.set(k, v); };
  set('q', 'sq'); set('type', 'stype'); set('exts', 'sexts');
  set('under', 'sunder'); set('path_contains', 'spath');
  set('size_gt', 'sgt'); set('size_lt', 'slt');
  set('newer_than', 'snewer'); set('older_than', 'solder');
  set('sort', 'ssort');
  const hostSel = $id('shost');
  if (hostSel) {
    for (const opt of Array.from(hostSel.selectedOptions || [])) {
      const v = (opt.value || '').trim();
      if (v) q.append('host', v);
    }
  }
  if ($id('sdesc')?.checked) q.set('desc', '1');
  const msg = $id('smsg');
  msg.textContent = t('search.searching');
  try {
    const { results } = await call(`/api/search?${q}`);
    msg.textContent = results.length ? (results.length === limit ? t('search.found.limit', { n: results.length, limit }) : t('search.found', { n: results.length })) : t('search.none');
    $id('sresults').replaceChildren(...results.map((r) => {
      const li = document.createElement('li');
      const path = document.createElement('code'); path.textContent = r.path;
      const what = document.createElement('span'); what.className = 'muted small'; what.textContent = ` ${r.host} · ${size(r.size)}`;
      li.append(path, what);
      return li;
    }));
  } catch (err) { msg.textContent = err.message; }
});

$id('spwform').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    await call('/api/me/password', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: $id('spwold').value, new_password: $id('spwnew').value }) });
    sfSignedOut('');
  } catch (err) { $id('spwmsg').textContent = err.message; }
});
