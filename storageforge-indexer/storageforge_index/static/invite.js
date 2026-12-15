'use strict';
/* The invite page (invite.html, routes_setup.py): no sign-in, no chrome. The token is the last part of the address; the page asks
   /invite/<token>/status for its step (trust, password, factor; done once the invite went all the way through) and shows that one.
   Trust is a step only the person can say they have done, so Continue moves on here; the server is asked again at each load. The
   device step is offered after the second factor when the invite offers it. The token goes only to this server, and the page sends
   no Referer (the server's Referrer-Policy). Public routes are limited to a few requests a minute: the page asks again slowly. On the
   factor step it also asks for the confirmation code the portal mails (/invite/<token>/code, a limit of its own) every few seconds while
   it is in view, and shows it with a copy button.
   A link made once the server had its authority ends in #ca=<fingerprint> (invites.fragment), which the browser never sends. That is
   the fingerprint the person is asked to check, and the page warns, and goes no further, when the one it is sent differs. A link
   without it shows the fingerprint the page is sent, as before. */
const INV = { token: decodeURIComponent(location.pathname.split('/')[2] || ''), trust: false, device: false, step: '', timer: null, codeTimer: null,
              linkFp: invLinkFingerprint() };
const INV_STEPS = ['bad', 'trust', 'password', 'factor', 'device', 'done'];
const INV_POLL_MS = 20000;
const INV_CODE_MS = 4000;
const invEl = (id) => document.getElementById(id);

/* The authority's fingerprint from the link's fragment, as the server writes one (AA:BB:...), or '' when the link has none. */
function invLinkFingerprint() {
  const m = /^#(?:.*&)?ca=([0-9a-fA-F]{64})(?:&|$)/.exec(location.hash || '');
  return m ? m[1].toUpperCase().match(/../g).join(':') : '';
}

/* The fingerprint to check: the link's when it has one, else the page's. A link's that the page contradicts stops everything here. */
function invFingerprint(sent) {
  const mine = INV.linkFp;
  invEl('ca-fp').textContent = mine || sent || '';
  invEl('ca-fp-link').hidden = !mine;
  invEl('ca-fp-page').hidden = !!mine;
  const mismatch = !!mine && mine !== (sent || '');
  invEl('ca-mismatch').hidden = !mismatch;
  invEl('trust-downloads').hidden = mismatch;
  invEl('trust-next').disabled = mismatch;
  invEl('pw-submit').disabled = mismatch;
}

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
  if (step === 'factor') { invPoll(); invCodePoll(0); }
  else {
    if (INV.timer) { clearTimeout(INV.timer); INV.timer = null; }
    if (INV.codeTimer) { clearTimeout(INV.codeTimer); INV.codeTimer = null; }
  }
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
  invFingerprint(s.ca_fingerprint);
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

/* The confirmation code the portal mailed, as soon as it is caught: shown until it is gone (used, or minutes old). */
async function invCode() {
  let got;
  try {
    got = await invFetch(`/invite/${encodeURIComponent(INV.token)}/code`);
  } catch { return; }                                  // too many tries: the next turn asks again
  if (got.status === 404) { invLoad(); return; }       // the link moved on (done) or stopped working: status says which
  const code = got.status === 200 ? got.body.code : null;
  invEl('code-value').textContent = code || '';
  invEl('code-box').hidden = !code;
  invEl('code-waiting').hidden = !!code;
}

function invCodePoll(ms = INV_CODE_MS) {
  if (INV.codeTimer) clearTimeout(INV.codeTimer);
  INV.codeTimer = setTimeout(async () => {
    INV.codeTimer = null;
    if (INV.step !== 'factor') return;
    if (document.visibilityState === 'visible') await invCode();
    if (INV.step === 'factor') invCodePoll();
  }, ms);
}

async function invCopy() {
  const code = invEl('code-value').textContent;
  try {
    await navigator.clipboard.writeText(code);
  } catch {
    const range = document.createRange();             // no clipboard here: the code is selected, for the person to copy
    range.selectNodeContents(invEl('code-value'));
    getSelection().removeAllRanges();
    getSelection().addRange(range);
    return;
  }
  const button = invEl('code-copy');
  button.textContent = t('invite.factor.copied');
  setTimeout(() => { button.textContent = t('invite.factor.copy'); }, 2000);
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
invEl('code-copy').addEventListener('click', invCopy);
invEl('device-skip').addEventListener('click', () => invShow('done'));
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && INV.step === 'factor') { invLoad(); invCodePoll(0); }
});
invLoad();
