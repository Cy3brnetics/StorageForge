'use strict';
/* Keys → SSH certificates: the certificate authority, which hosts StorageForge logs in to with a certificate, what was issued, and
   revoking. Nothing here reaches a host: a button that changes one stages a change plan, and Changes runs it. */

const caMsg = (msg, ok, plan) => {
  const m = $('#sshcamsg'); m.hidden = false; m.className = ok ? 'st-ok' : 'st-failed';
  m.replaceChildren(msg, ...(plan ? [' ', button('Open Changes', () => showTab('changes'), 'btn ghost sm')] : []));
};
const caDo = async (fn) => { try { await fn(); } catch (err) { caMsg(err.message, false); } };
const caStage = (body, what) => caDo(async () => {
  const r = await (await postJSON('/api/keys/ssh-ca/plan', body)).json();
  if (!r.plan_id) { caMsg('No host is given certificates yet, so there is nowhere to send it.', false); return; }
  caMsg(`${what}: ${r.tasks} step${r.tasks === 1 ? '' : 's'} staged in plan #${r.plan_id}. Nothing has run yet.`, true, true);
});

function caHostRow(h, manage) {
  const li = document.createElement('li');
  const cert = h.host_certificate;
  li.append(text('span', h.host), text('span', cert ? `host certificate until ${fmtDate(cert.expires_at)}${cert.renew ? ', ends soon' : ''}` : 'no host certificate', 'm'));
  const toggle = (what, label) => {
    const b = button(`${label}: ${h[what] ? 'on' : 'off'}`, () => caDo(async () => {
      await api(`/api/keys/ssh-ca/hosts/${encodeURIComponent(h.host)}`, jsonOpts('PUT', { console: h.console, scan: h.scan, [what]: !h[what] }));
      loadSshCa();
    }), 'btn ghost sm');
    b.setAttribute('aria-pressed', String(h[what]));
    b.disabled = !manage;
    return b;
  };
  li.append(toggle('console', 'Console'), toggle('scan', 'Scans'));
  if (manage) li.append(button(cert ? 'New host certificate' : 'Issue host certificate', () => caDo(async () => {
    const r = await (await postJSON(`/api/keys/ssh-ca/hosts/${encodeURIComponent(h.host)}/certificate`, {})).json();
    caMsg(`Host certificate for ${r.principals.join(', ')} issued. The trust step installs it on ${r.host}.`, true);
    loadSshCa();
  }), 'btn ghost sm'));
  if (can('plans.edit')) li.append(button('Stage trust', () => caDo(async () => {
    const minutes = (v) => (v === '' || (/^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 120) ? '' : 'Give 1 to 120 minutes, or leave it empty for no timer.');
    const accounts = (v) => (v === '' || /^[A-Za-z_][A-Za-z0-9_.-]{0,31}(\s*,\s*[A-Za-z_][A-Za-z0-9_.-]{0,31})*$/.test(v) ? '' : 'Account names, separated by commas, such as root,backup.');
    const form = await formDialog({ title: `Trust the SSH CA on ${h.host}?`, confirm: 'Stage trust',
      body: `Saves a change plan with the ssh-ca-trust step for ${h.host}; nothing runs until it is applied from Changes. Keys in authorized_keys go on working.`,
      fields: [
        { name: 'users', label: 'Accounts a certificate may log in as (comma-separated, blank = the ones StorageForge logs in as)', placeholder: 'root,backup', validate: accounts },
        { name: 'rollback', label: 'Roll back after minutes unless confirmed (1-120, blank = none)', value: '10', inputmode: 'numeric', validate: minutes },
      ] });
    if (form === null) return;
    await caStage({ kind: 'trust', hosts: [h.host], host_cert: !!cert, ...(form.users ? { users: form.users.replace(/\s+/g, '') } : {}),
      rollback: form.rollback === '' ? '' : Number(form.rollback) }, `Trust the CA on ${h.host}`);
  }), 'btn ghost sm'));
  return li;
}

function caCertRow(c, manage) {
  const li = document.createElement('li');
  const state = c.revoked_at ? `revoked by ${c.revoked_by}${c.revoked_reason ? ` (${c.revoked_reason})` : ''}` : c.ended ? 'ended' : 'valid';
  li.append(text('span', `${c.kind === 'host' ? 'host' : c.purpose} · ${c.host} · ${c.principals.join(', ')}`),
    text('span', `serial ${c.serial} · issued by ${c.issued_by} `, 'm'), timeEl(c.issued_at), text('span', ' · ends ', 'm'), timeEl(c.expires_at),
    text('span', state, c.revoked_at ? 'st-failed' : c.ended ? 'muted' : 'st-ok'));
  if (manage && !c.revoked_at && !c.ended) li.append(button('Revoke', () => caDo(async () => {
    const form = await formDialog({ title: `Revoke certificate ${c.serial}?`, confirm: 'Revoke', danger: true,
      body: `It stops logging in to ${c.host} once the revocation list has been installed there: stage the list afterwards. It cannot be taken back.`,
      fields: [{ name: 'reason', label: 'Reason (optional)', placeholder: 'compromised key / host retired' }] });
    if (form === null) return;
    const r = await (await postJSON(`/api/keys/ssh-ca/certificates/${c.serial}/revoke`, form.reason ? { reason: form.reason } : {})).json();
    caMsg(`Revoked. The revocation list is now version ${r.krl_version}: stage it for the hosts.`, true);
    loadSshCa();
  }), 'btn ghost sm danger'));
  return li;
}

function caUserCertForm(hosts, issued = null) {
  // a key the person holds: only its public half is pasted, and the certificate opens the accounts named on the one host chosen
  const pubkey = sfNode('textarea', { required: true, rows: 2, class: 'mono', placeholder: 'ssh-ed25519 AAAA… you@laptop', autocomplete: 'off', spellcheck: false });
  const host = sfNode('select', { required: true }, hosts.map((h) => sfNode('option', { value: h.host }, h.host)));
  const accounts = sfNode('input', { required: true, class: 'mono', placeholder: 'admin, backup', autocomplete: 'off', spellcheck: false });
  const hours = sfNode('input', { type: 'number', min: 1, max: 168, value: 8 });
  // the certificate just issued stays on show when the list is drawn again: it is public, and the person still has to copy it
  const out = sfNode('pre', { class: 'pub user-cert', hidden: !issued }, issued ? issued.certificate : '');
  const fld = (label, input) => sfNode('label', { class: 'sf-field' }, sfNode('span', {}, label), input);
  const form = sfNode('form', { class: 'stack' },
    fld('User SSH public key', pubkey), fld('Host', host), fld('Accounts on that host (comma-separated)', accounts), fld('Valid for (hours, up to 168)', hours),
    sfNode('div', { class: 'row end' }, sfNode('button', { class: 'btn pri sm', type: 'submit' }, 'Issue user certificate')), out);
  form.addEventListener('submit', (ev) => { ev.preventDefault(); caDo(async () => {
    const r = await (await postJSON('/api/keys/ssh-ca/user-certificate', {
      public_key: pubkey.value.trim(),
      host: host.value,
      users: accounts.value.split(/[,\s]+/).filter(Boolean),
      seconds: Math.max(300, Math.min(7 * 86400, Math.round(Number(hours.value || 8) * 3600))),
    })).json();
    await loadSshCa({ issued: r });
    caMsg(`User certificate serial ${r.serial} issued for ${r.principals.join(', ')} until ${fmtTime(r.expires_at)}. Save it beside the key as NAME-cert.pub; ${r.host} accepts it once it trusts the CA.`, true);
  }); });
  return sfNode('details', { open: !!issued }, sfNode('summary', {}, 'Issue a user SSH certificate'), form);
}

async function loadSshCa({ issued = null } = {}) {
  const box = $('#sshcabox');
  if (!box) return;
  try {
    const d = await getJSON('/api/keys/ssh-ca');
    const manage = can('keys.manage');
    if (!d.ca) {
      box.replaceChildren(text('p', 'There is no SSH CA yet.', 'muted'), manage ? button('Make the SSH CA', () => caDo(async () => {
        const r = await (await postJSON('/api/keys/ssh-ca', {})).json();
        caMsg(`The SSH CA was made in the vault (${r.fingerprint}).`, true);
        await Promise.all([loadKeys(), loadSshCa()]);
      }), 'btn sm') : '', await nebulaCaSection(manage));
      return;
    }
    const pub = text('code', d.ca.public_key, 'pub');
    const hosts = document.createElement('ol'); hosts.className = 'list';
    hosts.replaceChildren(...d.hosts.map((h) => caHostRow(h, manage)));
    if (!d.hosts.length) hosts.replaceChildren(text('li', 'No hosts yet.', 'muted'));
    const certs = d.certificates.length
      ? sfMoreList(d.certificates, (c) => caCertRow(c, manage), { limit: 8, label: 'certificates', tag: 'ol', className: 'list' })
      : text('p', 'No certificates issued yet.', 'muted');
    const krl = document.createElement('p'); krl.className = 'muted';
    krl.append(`Revocation list version ${d.krl_version}, naming ${d.revoked} certificate${d.revoked === 1 ? '' : 's'}. `);
    if (can('plans.edit')) krl.append(button('Stage the list for the hosts', () => caStage({ kind: 'krl' }, 'Revocation list'), 'btn ghost sm'));
    const kh = d.ca.known_hosts ? [text('p', 'Add to ~/.ssh/known_hosts to trust host certificates signed by this CA:', 'muted small'), text('code', d.ca.known_hosts, 'pub known-hosts')] : [];
    box.replaceChildren(
      text('p', `CA key ${d.ca.key} · ${d.ca.fingerprint}`, 'm'), pub,
      button('Copy public key', async (ev) => {
        try { await navigator.clipboard.writeText(d.ca.public_key); ev.target.textContent = 'Copied'; }
        catch { getSelection().selectAllChildren(pub); }
      }, 'btn ghost sm'),
      ...kh,
      text('h4', 'Hosts'),
      text('p', `Console and Scans: StorageForge logs in with a certificate made for that one login (${Math.round(d.seconds.console / 60)} minutes for a console, ${Math.round(d.seconds.scan / 60)} for a scan). The host has to trust the CA first: Stage trust writes the plan step. A host that does not trust it yet is still reached with the key, as before.`, 'muted'),
      hosts, manage && d.hosts.length ? caUserCertForm(d.hosts, issued) : '', text('h4', 'Certificates'), certs, krl,
      await nebulaCaSection(manage));
  } catch (err) { box.replaceChildren(text('p', err.message, 'muted')); }
}

async function nebulaCaSection(manage) {
  const wrap = document.createElement('section');
  wrap.className = 'stack';
  wrap.append(text('h4', 'Nebula Certificate Authorities'));
  let data;
  try { data = await getJSON('/api/keys/nebula'); } catch (err) { wrap.append(text('p', err.message, 'muted small')); return wrap; }
  const cas = data.cas || [];
  if (manage) {
    wrap.append(button('Create Nebula CA…', () => caDo(async () => {
      const f = await formDialog({
        title: 'Create Nebula CA',
        body: 'Generates an Ed25519 CA key in the vault and signs a self-signed Nebula v1 CA certificate.',
        fields: [
          { name: 'name', label: 'CA name', required: true, placeholder: 'home' },
          { name: 'networks', label: 'Allowed CIDR(s) (comma-separated, optional)', placeholder: '10.9.0.0/24' },
          { name: 'days', label: 'Validity in days (1–3660)', value: '730', inputmode: 'numeric' },
        ],
        confirm: 'Create CA',
      });
      if (!f) return;
      const r = await (await postJSON('/api/keys/nebula', { name: f.name.trim(), networks: f.networks.trim(), days: Number(f.days) || 730 })).json();
      caMsg(`Created Nebula CA ${r.name} (${r.fingerprint.slice(0, 12)}…).`, true);
      await Promise.all([loadKeys(), loadSshCa()]);
    }), 'btn sm'));
  }
  if (!cas.length) {
    wrap.append(text('p', 'No Nebula CAs yet.', 'muted small'));
    return wrap;
  }
  const list = document.createElement('ol');
  list.className = 'list';
  for (const ca of cas) {
    const li = document.createElement('li');
    li.className = 'stack';
    const nets = (ca.networks || []).length ? ` · nets ${(ca.networks || []).join(', ')}` : '';
    const exp = ca.not_after ? ` · expires ${fmtTime(ca.not_after)}` : '';
    const hdr = document.createElement('div');
    hdr.className = 'row wrap';
    hdr.append(text('b', ca.name), text('span', `${(ca.fingerprint || '').slice(0, 16)}…${nets}${exp} · ${(ca.blocklist || []).length} revoked`, 'm'));
    if (manage) {
      hdr.append(button('Sign host key…', () => caDo(async () => {
        const f = await formDialog({
          title: `Sign host key under Nebula CA ${ca.name}`,
          body: 'Paste the host X25519 public key PEM (from nebula-cert keygen). The private key stays on the host.',
          fields: [
            { name: 'name', label: 'Host cert name', required: true, placeholder: 'nas' },
            { name: 'address', label: 'Overlay IP/CIDR', required: true, placeholder: '10.9.0.5/24' },
            { name: 'groups', label: 'Groups (comma-separated, optional)', placeholder: 'servers,storage' },
            { name: 'days', label: 'Validity in days (optional)' },
            { name: 'public_key', label: 'NEBULA X25519 PUBLIC KEY PEM', required: true, multiline: true },
          ],
          confirm: 'Issue certificate',
        });
        if (!f) return;
        const r = await (await postJSON(`/api/keys/nebula/${encodeURIComponent(ca.name)}/issue`, {
          name: f.name.trim(), address: f.address.trim(), groups: f.groups.trim(),
          ...(f.days ? { days: Number(f.days) } : {}), public_key: f.public_key.trim(),
        })).json();
        caMsg(`Issued Nebula host certificate for ${r.name} (${r.address}).`, true);
        await noticeDialog({ title: `Nebula certificate for ${r.name}`, body: r.certificate });
        await loadSshCa();
      }), 'btn ghost sm'));
    }
    li.append(hdr);
    const issued = ca.issued || [];
    if (issued.length) {
      const ul = document.createElement('ul');
      ul.className = 'list';
      for (const c of issued) {
        const cli = document.createElement('li');
        const st = c.revoked ? 'revoked' : c.superseded ? 'replaced by a newer one' : c.not_after && c.not_after * 1000 < Date.now() ? 'expired' : 'active';
        cli.append(text('span', `${c.name} (${c.address})`),
          text('span', ` · ${st}${c.groups && c.groups.length ? ` · ${c.groups.join(', ')}` : ''}${c.not_after ? ` · ends ${fmtTime(c.not_after)}` : ''}`, 'm'));
        if (manage && !c.revoked) {
          cli.append(button('Revoke', () => caDo(async () => {
            if (!(await confirmDialog({ title: `Revoke Nebula certificate ${c.name}?`, body: 'Adds its fingerprint to the CA blocklist.', confirm: 'Revoke', danger: true }))) return;
            await postJSON(`/api/keys/nebula/${encodeURIComponent(ca.name)}/revoke`, { name: c.name });
            caMsg(`Revoked Nebula certificate ${c.name}.`, true);
            await loadSshCa();
          }), 'btn ghost sm danger'));
        }
        ul.append(cli);
      }
      li.append(ul);
    }
    list.append(li);
  }
  wrap.append(list);
  return wrap;
}
