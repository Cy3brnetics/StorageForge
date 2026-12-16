/* Signed-out guard, loaded first by the app and the planner. When the sign-in is gone (any 401, coming back to the tab, or the back
   button after signing out) the page is emptied and loaded again: the proxy then sends the browser to the sign-in portal, which brings
   it back here, so nothing loaded earlier stays on screen. Signing out goes to the portal's own sign-out. */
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
let sfTimer = 0;
function sfSessionEnds(at) {        // epoch seconds, from /api/me (a break-glass session ends; one from the portal ends there)
  clearTimeout(sfTimer);
  if (at) sfTimer = setTimeout(sfCheckSession, Math.min(Math.max(at * 1000 - Date.now() + 1500, 1000), 2 ** 31 - 1));
}
async function sfCheckSession() {
  try {
    const r = await fetch('/api/me', { credentials: 'same-origin', cache: 'no-store' });
    if (r.status === 401 || r.status === 403) { sfSignedOut('ended'); return; }
    if (r.ok) sfSessionEnds((await r.json()).session_ends);
  } catch { /* offline, or the proxy sent the portal: the next check tries again */ }
}
async function sfSignOut() {
  const got = await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }).then((r) => r.json()).catch(() => ({}));
  sfSignedOut('out', got.signout || '/authelia/logout');
}
setInterval(sfCheckSession, 60000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) sfCheckSession(); });
addEventListener('pageshow', (ev) => { if (ev.persisted) sfCheckSession(); });
sfCheckSession();
