'use strict';
/* Admin → Features: the parts of the web UI that are on or off for everyone on this server (features.py). In three steps, as a plan is:
   change the switches, review what that turns off and on (and what comes with it, as a feature that needs another goes off with it), then
   confirm, which asks for a fresh second factor (a 403 with reauth, kernel.js). The page then loads again, so every page and link follows. Turning a feature off hides it,
   refuses its API and stops its background work; its data is kept, and turning it on again shows it as it was. DOM APIs only. */

const FT = { state: null, draft: null };

const ftName = (n) => t(`features.${n}`);
const ftList = (names) => names.map(ftName).join(t('list.sep'));

/* What the draft changes, with what goes along: a feature that needs one turned off goes off, one turned on brings what it needs. */
function ftClose(draft, changed) {
  const notes = [];
  let moved = true;
  while (moved) {
    moved = false;
    for (const f of FT.state.features) {
      if (draft.has(f.name)) {
        for (const need of f.needs) {
          if (!draft.has(need)) {
            if (changed === f.name) { draft.add(need); notes.push(t('features.also.on', { need: ftName(need), name: ftName(f.name) })); }
            else { draft.delete(f.name); notes.push(t('features.also.off', { name: ftName(f.name), need: ftName(need) })); }
            moved = true;
          }
        }
      }
    }
  }
  return notes;
}

async function loadFeatures() {
  const box = $('#ad-features');
  if (!box) return;
  box.replaceChildren(sfNode('p', { class: 'muted' }, t('features.loading')));
  try {
    FT.state = await getJSON('/api/settings/features');
  } catch (err) {
    box.replaceChildren(sfNode('p', { class: 'sf-err', role: 'alert' }, err.message || String(err)));
    return;
  }
  FT.draft = new Set(FT.state.features.filter((f) => f.on).map((f) => f.name));
  ftEdit();
}

function ftEdit(notes = []) {
  const box = $('#ad-features');
  const rows = FT.state.features.map((f) => {
    const id = `ft-${f.name}`;
    const box1 = sfNode('input', { type: 'checkbox', id, checked: FT.draft.has(f.name), 'aria-describedby': `${id}-about` });
    box1.addEventListener('change', () => {
      if (box1.checked) FT.draft.add(f.name); else FT.draft.delete(f.name);
      ftEdit(ftClose(FT.draft, box1.checked ? f.name : null));
      $(`#${id}`)?.focus();
    });
    const facts = [
      f.needs.length ? t('features.needs', { list: ftList(f.needs) }) : '',
      f.needed_by.length ? t('features.neededby', { list: ftList(f.needed_by) }) : '',
    ].filter(Boolean);
    return sfNode('li', { class: 'ft-row' },
      // the checkbox says on or off to a screen reader; the word beside it says it to the eye, so its state is never colour alone
      sfNode('div', { class: 'row' }, sfNode('label', { for: id, class: 'ft-label' }, box1, ' ', sfNode('b', {}, ftName(f.name))),
        sfNode('span', { class: `ft-state small ${FT.draft.has(f.name) ? 'st-ok' : 'muted'}`, 'aria-hidden': 'true' }, FT.draft.has(f.name) ? t('features.state.on') : t('features.state.off'))),
      sfNode('p', { id: `${id}-about`, class: 'muted small' }, t(`features.${f.name}.about`), facts.length ? ` ${facts.join(' ')}` : ''),
      f.blockers.length ? sfNode('p', { class: 'small st-warn' }, t('features.blocked', { what: f.blockers.join(t('list.sep')) })) : null);
  });
  const changes = ftChanges();
  const review = sfNode('button', { type: 'button', class: 'sf-btn pri', id: 'ft-review', disabled: !changes.off.length && !changes.on.length }, t('features.review'));
  review.addEventListener('click', ftReview);
  box.replaceChildren(
    sfNode('p', { class: 'muted' }, t('features.lede')),
    sfNode('p', { class: 'muted small' }, t('features.always')),
    notes.length ? sfNode('div', { role: 'status', class: 'small' }, notes.map((n) => sfNode('p', {}, n))) : '',
    sfNode('ul', { class: 'ft-list stack', 'aria-label': t('features.title') }, rows),
    sfNode('div', { class: 'sf-actions' }, review));
}

function ftChanges() {
  const was = new Set(FT.state.features.filter((f) => f.on).map((f) => f.name));
  return { off: [...was].filter((n) => !FT.draft.has(n)), on: [...FT.draft].filter((n) => !was.has(n)) };
}

/* the review: what goes off and what comes on, and what stops it */
function ftReview() {
  const box = $('#ad-features');
  const { off, on } = ftChanges();
  const byName = Object.fromEntries(FT.state.features.map((f) => [f.name, f]));
  const blocked = off.flatMap((n) => byName[n].blockers.map((b) => `${ftName(n)}: ${b}`));
  const confirm = sfNode('button', { type: 'button', class: 'sf-btn pri', id: 'ft-confirm', disabled: blocked.length > 0 }, t('features.confirm'));
  const back = sfNode('button', { type: 'button', class: 'sf-btn ghost', id: 'ft-back' }, t('features.back'));
  const msg = sfNode('p', { class: 'sf-err', role: 'alert', hidden: true });
  back.addEventListener('click', () => ftEdit());
  confirm.addEventListener('click', async () => {
    msg.hidden = true;
    const wanted = FT.state.features.map((f) => f.name).filter((n) => !FT.draft.has(n));
    try {
      await api('/api/settings/features', { method: 'PUT', busy: confirm, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ off: wanted }) });
      announce(t('features.saved'));
      location.reload();                // every page, link and panel follows what the server now says
    } catch (err) {
      msg.textContent = err.message || String(err);
      msg.hidden = false;
    }
  });
  const heading = sfNode('h3', { id: 'ft-review-head', tabindex: -1 }, t('features.review.title'));
  box.replaceChildren(heading,
    off.length ? sfNode('section', { class: 'stack' }, sfNode('h4', {}, t('features.turnoff')), sfNode('ul', {}, off.map((n) => sfNode('li', {}, sfNode('b', {}, ftName(n)), ' ', t('features.off.what')))) ) : '',
    on.length ? sfNode('section', { class: 'stack' }, sfNode('h4', {}, t('features.turnon')), sfNode('ul', {}, on.map((n) => sfNode('li', {}, sfNode('b', {}, ftName(n)), ' ', t('features.on.what')))) ) : '',
    blocked.length ? sfNode('div', { class: 'stack', role: 'alert' }, sfNode('p', { class: 'st-warn' }, t('features.blocked.lede')), sfNode('ul', {}, blocked.map((b) => sfNode('li', {}, b)))) : '',
    sfNode('p', { class: 'muted small' }, t('features.confirm.what')),
    msg, sfNode('div', { class: 'sf-actions' }, back, confirm));
  heading.focus();
}

/* Admin → Features, under the switches: how long a web session may go unused before it is signed out (users.idle_minutes on the server,
   session.js on every page). Saving asks for a fresh second factor (a 403 with reauth, kernel.js) and is audited. */
async function loadIdleSetting() {
  const box = $('#ad-idle');
  if (!box) return;
  let cur;
  try {
    cur = await getJSON('/api/settings/session');
  } catch (err) {
    box.replaceChildren(sfNode('p', { class: 'sf-err', role: 'alert' }, err.message || String(err)));
    return;
  }
  const [lo, hi] = cur.range;
  const input = sfNode('input', { type: 'number', id: 'idle-minutes', min: lo, max: hi, step: 1, value: cur.idle_minutes, required: true,
                                  inputmode: 'numeric', 'aria-describedby': 'idle-about' });
  const msg = sfNode('p', { class: 'small', role: 'status' });
  const save = sfNode('button', { type: 'button', class: 'sf-btn pri', id: 'idle-save' }, t('idle.setting.save'));
  save.addEventListener('click', async () => {
    const n = Number(input.value);
    msg.className = 'small';
    if (!Number.isInteger(n) || n < lo || n > hi) {
      msg.className = 'small sf-err';
      msg.textContent = t('idle.setting.range', { lo, hi });
      input.focus();
      return;
    }
    try {
      const got = await (await api('/api/settings/session', { method: 'PUT', busy: save, headers: { 'Content-Type': 'application/json' },
                                                             body: JSON.stringify({ idle_minutes: n }) })).json();
      input.value = got.idle_minutes;
      msg.textContent = t('idle.setting.saved', { n: got.idle_minutes });
    } catch (err) {
      msg.className = 'small sf-err';
      msg.textContent = err.message || String(err);
    }
  });
  box.replaceChildren(
    sfNode('h3', {}, t('idle.setting.title')),
    sfNode('p', { id: 'idle-about', class: 'muted small' }, t('idle.setting.about', { lo, hi, def: cur.default })),
    sfNode('div', { class: 'row' }, sfNode('label', { for: 'idle-minutes' }, t('idle.setting.label')), input, save),
    msg);
}
