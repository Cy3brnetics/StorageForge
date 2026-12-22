/* Signed-out guard, loaded first by the app and the planner. When the sign-in is gone (any 401, coming back to the tab, or the back
   button after signing out) the page is emptied and loaded again: the proxy then sends the browser to the sign-in portal, which brings
   it back here, so nothing loaded earlier stays on screen. Signing out goes to the portal's own sign-out.

   The idle sign-out (sfIdle, below): the server ends a session nobody used for idle_minutes (/api/me), and counts as use only a page
   load and POST /api/session/alive. So this page sends that after input (at most every STAY_EVERY, from whichever tab of this browser
   sees it first: the tabs share one session, and through localStorage, the time of the last one), warns WARN before the end with a
   "Stay signed in" button, and at the end signs out. It goes by the clock, so a laptop that slept through the time signs out on waking. */
'use strict';
function sfEmptyPage() {      // nothing loaded stays, and nothing still loading runs on what is left: a script that has not run yet would find no page to set up
  sfSignedOut.gone = true;
  window.stop();
  document.body.replaceChildren();
}
function sfSignedOut(how = '', to = '') {   // how: '' | 'ended' | 'out'; to: where to go instead of this page again
  if (sfSignedOut.gone) return;
  sfSignedOut.gone = true;
  if (typeof sfLostWork === 'function') sfLostWork();      // the kernel notes what was kept and what could not be
  try { localStorage.removeItem('sf.route'); } catch { /* storage blocked */ }      // the route key of the session that is gone
  try { sessionStorage.removeItem('sf.sidebar.links'); sessionStorage.removeItem('sf.landed'); } catch { /* storage blocked */ }      // the next sign-in lands on the chosen page again
  sfEmptyPage();
  if (to) { location.replace(to); return; }
  location.reload();
}
/* A script of the page that did not arrive. The browser drops what it is loading when the network changes under it (a VPN or Wi-Fi switch,
   a container network made on the same machine), and the page then comes up looking whole with buttons that do nothing. So the page is
   loaded again, a little later each time and at most TRIES times in a row; after that it says so and leaves it to the person. Only while
   the page loads: nothing has been typed yet that a reload could lose. */
const sfParts = {
  KEY: 'sf.parts.tries', TRIES: 3, WAIT: 500, missing: false, leaving: false, timer: 0,
  tries() { return Number(sessionStorage.getItem(sfParts.KEY)) || 0; },
  lost() {
    if (sfParts.missing || sfParts.leaving || sfSignedOut.gone) return;
    sfParts.missing = true;
    document.documentElement.dataset.partsMissing = '1';           // for whatever drives the page (tests/signin.py)
    let n = sfParts.TRIES;                                          // storage blocked: nothing would count the tries, so none is made
    try { n = sfParts.tries(); if (n < sfParts.TRIES) sessionStorage.setItem(sfParts.KEY, String(n + 1)); } catch { n = sfParts.TRIES; }
    if (n < sfParts.TRIES) sfParts.timer = setTimeout(() => { if (!sfSignedOut.gone) location.reload(); }, sfParts.WAIT * (n + 1));
    else sfParts.say();
  },
  loaded() {                                                        // the load event: every script has arrived or failed
    if (typeof t !== 'function' && document.querySelector('script[src="/i18n.js"]')) sfParts.lost();     // it comes before this file, so its error was not heard
    if (!sfParts.missing) try { sessionStorage.removeItem(sfParts.KEY); } catch { /* storage blocked */ }
  },
  say() {
    const box = document.createElement('div');
    box.id = 'sf-partsmissing';
    box.className = 'sf-idlewarn';
    box.setAttribute('role', 'alert');
    const msg = document.createElement('span');
    msg.textContent = sfIdle.text('parts.missing', {}, 'Part of this page did not load, so some of it will not work.');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sf-btn pri';
    btn.textContent = sfIdle.text('parts.reload', {}, 'Load it again');
    btn.addEventListener('click', () => { try { sessionStorage.removeItem(sfParts.KEY); } catch { /* storage blocked */ } location.reload(); });
    box.append(msg, btn);
    document.body.append(box);
  },
};
addEventListener('error', (ev) => { if (document.readyState !== 'complete' && ev.target?.tagName === 'SCRIPT') sfParts.lost(); }, true);      // a failed load does not bubble: heard on the way down
addEventListener('load', () => sfParts.loaded());
addEventListener('beforeunload', () => { sfParts.leaving = true; clearTimeout(sfParts.timer); });       // going elsewhere: what that cuts off is not missing, and the reload must not bring it back
let sfTimer = 0;
function sfSessionEnds(at) {        // epoch seconds, from /api/me (a break-glass session ends; one from the portal ends there)
  clearTimeout(sfTimer);
  if (at) sfTimer = setTimeout(sfCheckSession, Math.min(Math.max(at * 1000 - Date.now() + 1500, 1000), 2 ** 31 - 1));
}
async function sfCheckSession() {
  try {
    const r = await fetch('/api/me', { credentials: 'same-origin', cache: 'no-store' });
    if (r.status === 401 || r.status === 403) {
      const got = await r.json().catch(() => ({}));
      sfSignedOut('ended', got.idle ? sfIdleSignout(got.signout) : '');    // signed out for being idle: the sign-in service's sign-out
      return;
    }
    if (r.ok) {
      const me = await r.json();
      sfSessionEnds(me.session_ends);
      sfIdle.start(me.idle_minutes, me.signout);
    }
  } catch { /* offline, or the proxy sent the portal: the next check tries again */ }
}
function sfIdleSignout(to) {           // the sign-in service's sign-out, back to this page once signed in again
  const out = to || '/authelia/logout';
  return out.startsWith('/authelia/') ? `${out}?rd=${encodeURIComponent(location.href)}` : out;
}
async function sfSignOut() {
  sfIdle.write(sfIdle.OUT, sfIdle.now());          // the other tabs of this browser sign out with this one
  const got = await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }).then((r) => r.json()).catch(() => ({}));
  sfSignedOut('out', got.signout || '/authelia/logout');
}
const sfIdle = {
  LAST: 'sf.idle.last', OUT: 'sf.idle.out', STAY: '/api/session/alive', STAY_EVERY: 30000, WARN: 120000, MIN_INPUT_GAP: 1000,
  EVENTS: ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'scroll'],
  now: () => Date.now(),
  ms: 0, signout: '', last: 0, started: 0, input: 0, timer: 0, box: null, warning: false, listening: false,
  read(key) { try { return Number(localStorage.getItem(key)) || 0; } catch { return 0; } },
  write(key, v) { try { localStorage.setItem(key, String(v)); } catch { /* storage blocked: this tab keeps its own clock */ } },
  // the last time the server was told a person is here, by this tab or another; a time ahead of the clock is not believed
  lastStay() { const other = sfIdle.read(sfIdle.LAST); return Math.max(sfIdle.last, other <= sfIdle.now() ? other : 0); },
  left() { return sfIdle.lastStay() + sfIdle.ms - sfIdle.now(); },
  async stay(force = false) {
    const t0 = sfIdle.now();
    if (!force && t0 - sfIdle.lastStay() < sfIdle.STAY_EVERY) return;
    sfIdle.last = t0;                  // first, so a burst of input sends one
    sfIdle.write(sfIdle.LAST, t0);
    try {
      const r = await fetch(sfIdle.STAY, { method: 'POST', credentials: 'same-origin', cache: 'no-store' });
      if (r.status === 401) { const got = await r.json().catch(() => ({})); sfSignedOut('ended', got.idle ? sfIdleSignout(got.signout) : ''); }
    } catch { /* offline: the next input tries again */ }
    sfIdle.check();
  },
  onInput() {
    const t0 = sfIdle.now();
    if (t0 - sfIdle.input < sfIdle.MIN_INPUT_GAP) return;           // pointermove comes many times a second
    sfIdle.input = t0;
    if (sfIdle.ms && sfIdle.left() > 0) sfIdle.stay();
  },
  listen() {
    if (sfIdle.listening) return;
    sfIdle.listening = true;
    for (const type of sfIdle.EVENTS) document.addEventListener(type, () => sfIdle.onInput(), { capture: true, passive: true });
    document.addEventListener('visibilitychange', () => sfIdle.check());
    addEventListener('storage', (ev) => { if (ev.key === sfIdle.LAST || ev.key === sfIdle.OUT) sfIdle.check(); });
  },
  // minutes: from /api/me (none: no idle sign-out, as on the break-glass socket). The page load itself counted as use on the server.
  start(minutes, signout) {
    const ms = Math.max(0, Number(minutes) || 0) * 60000;
    sfIdle.signout = signout || '';
    if (ms === sfIdle.ms) return;
    sfIdle.ms = ms;
    if (!ms) { clearInterval(sfIdle.timer); sfIdle.timer = 0; sfIdle.clear(); return; }
    if (!sfIdle.started) { sfIdle.started = sfIdle.now(); sfIdle.last = sfIdle.started; sfIdle.write(sfIdle.LAST, sfIdle.started); }
    sfIdle.listen();
    if (!sfIdle.timer) sfIdle.timer = setInterval(() => sfIdle.check(), 1000);
    sfIdle.check();
  },
  // what the clock says now: 'off', 'ok', 'warn' (with the seconds left on screen), or 'out' (signed out, here or in another tab)
  check() {
    if (!sfIdle.ms || sfSignedOut.gone) return 'off';
    if (sfIdle.read(sfIdle.OUT) > sfIdle.started) { sfIdle.out(false); return 'out'; }
    const left = sfIdle.left();
    if (left <= 0) { sfIdle.out(true); return 'out'; }
    if (left <= sfIdle.WARN) { sfIdle.warn(Math.ceil(left / 1000)); return 'warn'; }
    sfIdle.clear();
    return 'ok';
  },
  text(key, params, fallback) {        // the console page loads no catalog: its English stands in
    return typeof t === 'function' ? t(key, params) : fallback.replace(/\{(\w+)\}/g, (_, k) => String(params?.[k] ?? ''));
  },
  warn(seconds) {
    if (!sfIdle.box) {
      const box = document.createElement('div');
      box.id = 'sf-idlewarn';
      box.className = 'sf-idlewarn';
      box.setAttribute('role', 'alertdialog');
      box.setAttribute('aria-labelledby', 'sf-idlewarn-text');
      if ('popover' in box) box.popover = 'manual';                 // above an open dialog, where the browser has popovers
      const msg = document.createElement('span');
      msg.id = 'sf-idlewarn-text';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sf-btn pri';
      btn.id = 'sf-idlewarn-stay';
      btn.textContent = sfIdle.text('idle.stay', {}, 'Stay signed in');
      btn.addEventListener('click', () => sfIdle.stay(true));
      box.append(msg, btn);
      document.body.append(box);
      sfIdle.box = box;
    }
    const m = Math.floor(seconds / 60), s = seconds % 60;
    const when = m ? `${m}:${String(s).padStart(2, '0')}` : sfIdle.text('idle.seconds', { n: s }, '{n} s');
    sfIdle.box.querySelector('#sf-idlewarn-text').textContent = sfIdle.text('idle.warn', { when }, 'No activity for a while: signing out in {when}.');
    if (!sfIdle.warning) {
      sfIdle.warning = true;
      sfIdle.box.hidden = false;
      try { if (sfIdle.box.popover) sfIdle.box.showPopover(); } catch { /* shown as a fixed box */ }
      sfIdle.box.querySelector('#sf-idlewarn-stay').focus({ preventScroll: true });
    }
  },
  clear() {
    if (!sfIdle.warning || !sfIdle.box) return;
    sfIdle.warning = false;
    try { if (sfIdle.box.popover) sfIdle.box.hidePopover(); } catch { /* not shown as a popover */ }
    sfIdle.box.hidden = true;
  },
  // signed out: this tab tells the others (mine: it is the one that ran out), ends its session here and goes to the sign-in service's sign-out
  async out(mine) {
    clearInterval(sfIdle.timer);
    sfIdle.timer = 0;
    sfIdle.ms = 0;
    sfIdle.clear();
    if (mine) {
      sfIdle.write(sfIdle.OUT, sfIdle.now());
      // the server ends it as its own idle sign-out does: here, and at the sign-in service, so this sign-in is not taken again
      await fetch('/api/logout', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
                                   body: JSON.stringify({ idle: true }) }).catch(() => {});
    }
    sfSignedOut('out', sfIdleSignout(sfIdle.signout));
  },
};
setInterval(sfCheckSession, 60000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) sfCheckSession(); });
addEventListener('pageshow', (ev) => { if (ev.persisted) sfCheckSession(); });
sfCheckSession();
