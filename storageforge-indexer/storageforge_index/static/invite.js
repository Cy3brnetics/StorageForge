'use strict';
/* The invite page (invite.html, routes_setup.py): no sign-in, no chrome. The token is the last part of the address; the page asks
   /invite/<token>/status for its step (trust, password, factor; done once the invite went all the way through) and shows that one.
   Trust is a step only the person can say they have done, so Continue moves on here; the server is asked again at each load. The
   device step is offered after the second factor when the invite offers it. The token goes only to this server, and the page sends
   no Referer (the server's Referrer-Policy). Public routes are limited to a few requests a minute: the page asks again slowly. */
const INV = { token: decodeURIComponent(location.pathname.split('/')[2] || ''), trust: false, device: false, step: '', timer: null };
const INV_STEPS = ['bad', 'trust', 'password', 'factor', 'device', 'done'];
const INV_POLL_MS = 20000;
const invEl = (id) => document.getElementById(id);

function invSay(text) {
  const msg = invEl('invite-msg');
  msg.textContent = text || '';
  msg.hidden = !text;
}

function invShow(step) {
  INV.step = step;
  invEl('invite-loading').hidden = true;
  for (const s of INV_STEPS) invEl(`step-${s}`).hidden = s !== step;
  const order = [...(INV.trust ? ['trust'] : []), 'password', 'factor', ...(INV.device ? ['device'] : [])];
  const n = order.indexOf(step);
  const at = invEl('invite-step');
  at.hidden = n < 0;
  at.textContent = n < 0 ? '' : t('invite.step', { n: n + 1, total: order.length });
  if (step === 'factor') invPoll();
  else if (INV.timer) { clearTimeout(INV.timer); INV.timer = null; }
  if (step === 'password') invEl('pw1').focus();
}

/* The answer of a public route, with its status: a 429 says to wait, anything else unexpected is said as it is. */
async function invFetch(path, opts = {}) {
  const r = await fetch(path, { cache: 'no-store', credentials: 'same-origin', ...opts });
  let body = {};
  try { body = await r.json(); } catch { /* not JSON */ }
  if (r.status === 429) throw new Error(t('invite.slow'));
  return { status: r.status, body };
}

async function invLoad() {
  let got;
  try {
    got = await invFetch(`/invite/${encodeURIComponent(INV.token)}/status`);
  } catch (err) {
    invSay(err.message);
    return;
  }
  invSay('');
  const s = got.body;
  if (got.status === 404) { invShow('bad'); return; }
  if (got.status !== 200) { invSay(s.error || t('invite.failed')); return; }
  if (s.step === 'done') { invShow(INV.device && INV.step !== 'done' ? 'device' : 'done'); return; }
  INV.device = !!s.device;
  if (s.portal_url) invEl('portal').href = s.portal_url;
  invEl('ca-fp').textContent = s.ca_fingerprint || '';
  if (s.step === 'trust') INV.trust = true;
  // Continue on the trust step is the person's word, kept until the page is loaded again
  if (s.step === 'trust' && INV.step === 'password') return;
  invShow(s.step);
}

function invPoll() {
  if (INV.timer) clearTimeout(INV.timer);
  INV.timer = setTimeout(async () => {
    INV.timer = null;
    if (INV.step !== 'factor') return;
    if (document.visibilityState === 'visible') await invLoad();
    if (INV.step === 'factor') invPoll();
  }, INV_POLL_MS);
}

async function invPassword(ev) {
  ev.preventDefault();
  const a = invEl('pw1').value, b = invEl('pw2').value;
  if (a !== b) { invSay(t('invite.password.mismatch')); return; }
  const button = invEl('pw-submit');
  button.disabled = true;
  try {
    const got = await invFetch(`/invite/${encodeURIComponent(INV.token)}/password`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: a }),
    });
    if (got.status === 404) { invShow('bad'); return; }
    if (got.status !== 200) { invSay(got.body.error || t('invite.failed')); return; }
    invEl('pw1').value = ''; invEl('pw2').value = '';
    invSay('');
    if (got.body.portal_url) invEl('portal').href = got.body.portal_url;
    invShow('factor');
  } catch (err) {
    invSay(err.message);
  } finally {
    button.disabled = false;
  }
}

invEl('trust-next').addEventListener('click', () => invShow('password'));
invEl('step-password').addEventListener('submit', invPassword);
invEl('factor-check').addEventListener('click', () => invLoad());
invEl('device-skip').addEventListener('click', () => invShow('done'));
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && INV.step === 'factor') invLoad(); });
invLoad();
