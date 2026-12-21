'use strict';
/* Standalone Administration & Vault window (/admin): manages Keys, Enclave/Agent/SSH CA,
   Connections, Secrets, Accounts & Roles, Host Users, and Audit Log & Backups cleanly in focused sections. */

const AD_SECS = {
  setup: [t('setup.title'), t('setup.sub')],
  keys: ['SSH Keys', 'Generate and inspect SSH keys kept in the vault.'],
  connections: ['Connections', 'Manage SSH access and platform APIs from one place.'],
  enclave: ['Enclave, Agent & SSH CA', 'Vault step-up verification, host agents, and short-lived SSH certificates.'],
  secrets: ['Secrets', 'Manage vault secrets used by plan steps.'],
  users: [t('admin.users.title'), t('admin.users.sub')],
  hostusers: ['Host Users', 'Create, change and remove Linux and Samba accounts across every host, and change all their passwords at once.'],
  audit: ['Audit Log & Backups', 'Tamper-evident audit chain verification and essentials backups of this server.'],
  maintenance: ['Controller maintenance', 'Configuration, upgrades and service operations.'],
  features: [t('features.title'), t('features.sub')],
  account: ['My Password', 'Change the password and the hardware keys of your signed-in account.'],
};

const AD = { sec: 'keys', booted: false };

function adAllowed(sec) {
  if (sec === 'setup') return can('settings.manage') || can('accounts.manage');
  if (sec === 'connections') return can('keys.view') || can('deploy.view');
  if (sec === 'keys' || sec === 'enclave' || sec === 'secrets') return can('keys.view');
  if (sec === 'users') return can('users.manage') || can('roles.manage');
  if (sec === 'hostusers') return can('hostusers.manage');
  if (sec === 'audit') return can('audit.view') || can('audit.verify') || can('backups.view');
  if (sec === 'features') return can('settings.manage');
  return true;
}

function adOpen(sec, push = true) {
  if (!AD_SECS[sec] || !adAllowed(sec)) {
    sec = Object.keys(AD_SECS).find(adAllowed) || 'account';
  }
  if (sec !== AD.sec) {
    $('#instmsg').hidden = true;
    $('#ad-deploy-setup').replaceChildren();
    $('#instpw').value = '';
    const token = $('#plattoken');
    if (token) token.value = '';
    if (typeof huForgetCsv === 'function') huForgetCsv();     // new passwords stay on screen only while their section does
  }
  AD.sec = sec;
  document.querySelectorAll('#adnav button').forEach((b) => {
    const on = b.dataset.sec === sec;
    if (on) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  for (const id of Object.keys(AD_SECS)) {
    const elSec = $(`#ad-sec-${id}`);
    if (elSec) elSec.hidden = id !== sec;
  }
  const [title, sub] = AD_SECS[sec];
  $('#adtitle').textContent = title;
  $('#adsub').textContent = sub;
  if (push && AD.booted) sfPushHash(sfFormatHash([sec]));
  if (sec === 'setup') loadSetup();
  if (sec === 'keys') loadKeys();
  if (sec === 'connections') loadConnections();
  if (sec === 'enclave') { loadEnclave(); if (sfFeatureOn('agent')) loadAgents(); loadSshCa(); }
  if (sec === 'secrets') loadSecrets();
  if (sec === 'users') loadUsers();
  if (sec === 'hostusers') loadHostUsers();
  if (sec === 'audit') loadAudit();
  if (sec === 'maintenance' && typeof loadMaintenance === 'function') loadMaintenance();
  if (sec === 'features') { loadFeatures(); loadIdleSetting(); }
  if (sec === 'account' && typeof loadAccountKeys === 'function') loadAccountKeys();
}

document.querySelectorAll('#adnav button').forEach((b) => b.addEventListener('click', () => adOpen(b.dataset.sec)));

sfPaletteSource(() => {
  if (!ME) return [];
  return Object.entries(AD_SECS).filter(([id]) => adAllowed(id)).map(([id, [title]]) => ({
    label: `Admin: ${title}`,
    hint: 'Admin section',
    run: () => adOpen(id),
  }));
});

(async function boot() {
  try {
    const me = await sfMe();
    setMe(me);
    if (me.site) document.title = sfDocTitle(me.site, 'Admin & Vault');
    document.querySelectorAll('#adnav button').forEach((b) => { b.hidden = !adAllowed(b.dataset.sec); });
    const p = sfParseHash();
    const initial = location.pathname === '/admin/users' ? 'users' : (p.parts[0] || p.q.get('tab') || 'keys');
    adOpen(initial, false);
    if (typeof loadAdminSummary === 'function') loadAdminSummary();
    AD.booted = true;
    sfReplaceHash(sfFormatHash([AD.sec]));
    window.addEventListener('hashchange', () => {
      const next = sfParseHash().parts[0] || 'keys';
      if (next !== AD.sec) adOpen(next, false);
    });
    document.addEventListener('sf:scan', () => {
      if (!AD.booted || document.querySelector('dialog[open]')) return;
      if (typeof loadAdminSummary === 'function') loadAdminSummary();
      if (AD.sec === 'audit') loadAudit();
      if (AD.sec === 'connections' && can('deploy.view')) loadAdminDeployAccess();
    });
  } catch (err) {
    if (!/Sign in/.test(err.message)) notify(err.message, 'error');
  } finally {
    document.documentElement.dataset.routeReady = '1';
  }
})();
