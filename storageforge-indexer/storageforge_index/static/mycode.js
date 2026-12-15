'use strict';
/* A person's own confirmation code (mycode.html, routes_setup.py): while they add a second factor at the portal, it mails a code, and
   this page shows it. It asks /api/account/code every few seconds while in view (30 a minute is the limit) and shows the code only
   while there is one; nothing at all otherwise. An account that already has a second factor is shown no code, only to use that factor. */
const MYCODE_MS = 4000;
const myEl = (id) => document.getElementById(id);
let myTimer = null;

function mySay(text) {
  myEl('mycode-msg').textContent = text || '';
  myEl('mycode-msg').hidden = !text;
}

function myShow(code, secondFactor = false) {
  myEl('mycode-value').textContent = code || '';
  myEl('mycode-box').hidden = !code;
  myEl('mycode-waiting').hidden = !!code || secondFactor;
  myEl('mycode-factor').hidden = !secondFactor;
}

async function myCode() {
  let r;
  try {
    r = await fetch('/api/account/code', { cache: 'no-store', credentials: 'same-origin', headers: { Accept: 'application/json' } });
  } catch {
    return;                                            // the network: the next turn asks again
  }
  if (r.status === 401) { location.reload(); return; }   // signed out: the portal takes the page back
  if (r.status === 429) { mySay(t('mycode.slow')); return; }
  let body = {};
  try { body = await r.json(); } catch { /* not JSON */ }
  if (r.status !== 200) { myShow(null); mySay(body.error || t('mycode.failed')); return; }
  mySay('');
  myShow(body.code, !!body.second_factor);             // an account with a second factor confirms it is them with it: no code here
}

function myPoll(ms = MYCODE_MS) {
  if (myTimer) clearTimeout(myTimer);
  myTimer = setTimeout(async () => {
    myTimer = null;
    if (document.visibilityState === 'visible') await myCode();
    myPoll();
  }, ms);
}

async function myCopy() {
  const code = myEl('mycode-value').textContent;
  try {
    await navigator.clipboard.writeText(code);
  } catch {
    const range = document.createRange();             // no clipboard here: the code is selected, for the person to copy
    range.selectNodeContents(myEl('mycode-value'));
    getSelection().removeAllRanges();
    getSelection().addRange(range);
    return;
  }
  const button = myEl('mycode-copy');
  button.textContent = t('mycode.copied');
  setTimeout(() => { button.textContent = t('mycode.copy'); }, 2000);
}

myEl('mycode-copy').addEventListener('click', myCopy);
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') myPoll(0); });
myPoll(0);
