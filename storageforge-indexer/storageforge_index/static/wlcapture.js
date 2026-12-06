'use strict';
/* Workload capture, adoption and drift controls shared by Infra -> Workloads (infraview.js) and /workloads (workloads.js).
   DOM APIs only (kernel.js, ui.js / app.js: el, text, button, can, getJSON, postJSON, api, download, confirmDialog, notify, fmtTime). */

const WL_CAPTURE_SUFFIX = { compose: '.compose.yaml', quadlet: '.container', libvirt: '.xml', incus: '.yaml' };

function wlCapTable(heads, rows) {
  const table = document.createElement('table');
  const tr = document.createElement('tr');
  for (const h of heads) tr.append(text('th', h));
  const head = document.createElement('thead'); head.append(tr);
  const body = document.createElement('tbody');
  for (const row of rows) {
    const r = document.createElement('tr');
    for (const [i, c] of row.entries()) {
      const td = document.createElement('td');
      td.dataset.label = heads[i];
      td.append(c instanceof Node ? c : document.createTextNode(c == null ? '' : String(c)));
      r.append(td);
    }
    body.append(r);
  }
  table.append(head, body);
  const wrap = document.createElement('div'); wrap.className = 'inf-table'; wrap.append(table);
  return wrap;
}

function wlCaptureDrift(c) {
  if (c.state === 'gone') return text('span', 'Gone from the index', 'st-warn');
  const drift = c.drift || [];
  if (!drift.length) return text('span', 'Matches the index', 'st-ok');
  const value = (v) => (Array.isArray(v) ? v.join(', ') : String(v ?? '')) || '—';
  return el('details', {}, el('summary', {}, `${drift.length} changed field${drift.length === 1 ? '' : 's'}`),
    wlCapTable(['Field', 'Captured', 'Latest reading'], drift.map((d) => [d.field, value(d.captured), value(d.now)])));
}

function wlCaptureControls(w, onSaved) {
  if (w.source === 'api' || w.state === 'defined' || w.kind === 'pod' || w.kind === 'kube' || !['docker', 'podman', 'incus', 'libvirt'].includes(w.runtime)) return null;
  const formats = ['docker', 'podman'].includes(w.runtime) ? ['compose', 'quadlet'] : [w.runtime];
  const preview = el('div', { class: 'stack' });
  const format = el('select', { 'aria-label': 'Capture format', onchange: () => preview.replaceChildren() },
    ...formats.map((f) => new Option(f, f)));
  format.value = w.capture?.format || formats[0];
  const capture = button('Preview capture', async () => {
    const params = { host: w.host, name: w.name, runtime: w.runtime, format: format.value };
    try {
      const { definition } = await getJSON('/api/workloads/capture?' + new URLSearchParams(params));
      if (params.format !== format.value) return;
      preview.replaceChildren(text('pre', definition));
      if (can('plans.edit')) preview.append(button(w.capture ? 'Replace saved capture' : 'Adopt workload', async () => {
        try {
          await postJSON('/api/workloads/captures', params);
          notify(`Saved the ${params.format} capture of ${w.name}.`);
          if (preview.isConnected && typeof onSaved === 'function') await onSaved();
        } catch (err) { notify(err.message, 'error'); }
      }, 'btn sm'));
    } catch (err) { notify(err.message, 'error'); }
  }, 'btn sm');
  return el('div', { class: 'stack' }, el('div', { class: 'row wrap' }, format, capture,
    w.capture ? wlCaptureDrift(w.capture) : null), preview);
}

function wlCaptureTable(captures, { onForgot, showHost = true } = {}) {
  if (!captures.length) return text('p', 'No saved captures.', 'muted small');
  const when = (t) => (t ? fmtTime(t) : 'not read');
  const heads = showHost ? ['Host', 'Workload', 'Capture', 'Drift', 'Definition'] : ['Workload', 'Capture', 'Drift', 'Definition'];
  return wlCapTable(heads, captures.map((c) => {
    const actions = el('div', { class: 'row wrap' },
      button('Download ' + c.format, () => download(`/api/workloads/captures/${c.id}?raw=1`, c.name + (WL_CAPTURE_SUFFIX[c.format] || '')), 'btn sm'),
      can('plans.edit') ? button('Forget', async () => {
        if (!(await confirmDialog({ title: `Forget saved capture of ${c.name}?`, body: 'Removes the saved definition and stops tracking drift for it. Nothing on the host changes.', confirm: 'Forget', danger: true }))) return;
        try {
          await api(`/api/workloads/captures/${c.id}`, { method: 'DELETE' });
          notify(`Forgot capture of ${c.name}.`);
          if (typeof onForgot === 'function') await onForgot();
        } catch (err) { notify(err.message, 'error'); }
      }, 'btn ghost sm danger') : null);
    const cols = [`${c.runtime} · ${c.name}`, when(c.captured_at), wlCaptureDrift(c), actions];
    return showHost ? [c.host, ...cols] : cols;
  }));
}
