/* The break-glass sign-in page (breakglass.py), served only on the break-glass socket: a one-time code made on the machine opens a
   session as the break-glass admin. On success it goes back to ?next= (a path on this site only), keeping the #fragment. */
'use strict';
const q = new URLSearchParams(location.search);
const next = /^\/(?![/\\])\S*$/.test(q.get('next') || '') ? q.get('next') : '/';
const msg = document.getElementById('loginmsg');
function say(text) { msg.textContent = text; msg.hidden = !text; }
if (q.get('ended')) say('The break-glass session ended. Make a new code to go on.');
else if (q.get('out')) say('Signed out.');
// work the page held when the session ended: what is still in this browser, and what could not be kept (kernel.js, sfLostWork)
try {
  const lost = JSON.parse(localStorage.getItem('sf.lostwork') || 'null');
  localStorage.removeItem('sf.lostwork');
  if (lost && Date.now() - lost.at < 3600000) {
    const parts = [lost.kept.length ? `Kept in this browser until you sign in again: ${lost.kept.join(', ')}.` : '', lost.lost.length ? `Could not be kept: ${lost.lost.join(', ')}.` : ''];
    say([msg.textContent, ...parts].filter(Boolean).join(' '));
  }
} catch { /* nothing to say */ }

document.getElementById('loginform').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const code = document.getElementById('code');
  const body = JSON.stringify({ code: code.value.trim() });
  code.value = '';
  try {
    const res = await fetch('/api/breakglass', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body });
    if (!res.ok) { say((await res.json().catch(() => ({}))).error || res.statusText); code.focus(); return; }
    try { localStorage.removeItem('sf.route'); } catch { /* storage blocked */ }
    location.replace(next + (next.includes('#') ? '' : location.hash));
  } catch (err) { say(err.message); }
});

document.getElementById('login-submit').disabled = false;
