'use strict';
/* The storage network's relay paths (ringpath.py, sfnetwork.paths), the Paths tab of Infrastructure → storage network, beside the
   network, its rules and its traffic (sfnetview.js draws the tabs and calls ringPaths). Each member's path probe pings its peers
   over the network and the next reading carries what it saw; the matrix shows it, the pairs table says which relay each pair with
   the controller takes, and the last table the relay ports the plan staged. A pair is switched by its caller's probe from the
   signed paths, never from this page. Every string goes through t()
   (locales/en.json); names and addresses reach the page as text only. Loaded after sfnetview.js, whose helpers it uses. */

function ringName(d, name) {
  const n = (d.nodes || []).find((x) => x.name === name);
  return n && n.link ? t('ring.controller') : name;
}

function ringState(state) {
  const cls = state === 'up' ? 'st-ok' : state === 'down' ? 'st-failed' : 'muted';
  return sfNode('span', { class: cls }, t(`ring.state.${state}`));
}

function ringWhen(ts) { return ts ? timeEl(ts) : sfNode('span', { class: 'muted' }, t('ring.never')); }

function ringProbe(n) {
  if (!n.probe) return sfNode('span', { class: 'muted' }, t('ring.probe.link'));
  if (n.probe.refused) return sfNode('span', { class: 'st-warn' }, t('ring.probe.refused'));
  if (n.probe.no_systemd) return sfNode('span', { class: 'muted' }, t('ring.probe.no_systemd'));
  if (n.probe.unreadable) return sfNode('span', { class: 'st-warn' }, t('ring.probe.unreadable'));
  if (!n.probe.seen) return sfNode('span', { class: 'st-warn' }, t('ring.probe.none'));
  return sfNode('span', { class: n.probe.current ? 'st-ok' : 'st-warn' }, t(n.probe.current ? 'ring.probe.current' : 'ring.probe.old'));
}

// how its peers probe a member: pings, or a TCP connection to its SSH port where its rules drop pings
function ringHow(n) {
  const m = /^tcp:(\d+)$/.exec(n.how || '');
  return m ? sfNode('span', { class: 'muted small' }, ' ', t('ring.how.tcp', { port: m[1] })) : '';
}

async function ringMember(n) {
  const f = await formDialog({
    title: t('ring.member.title', { name: n.name }), confirm: t('ring.member.confirm'), body: t('ring.member.body'),
    fields: [
      { name: 'relay', label: t('ring.member.relay'), type: 'checkbox', value: !!n.relay },
      { name: 'domain', label: t('ring.member.domain'), value: n.domain || '', placeholder: t('ring.member.domain.ph'), maxlength: 63 },
    ],
  });
  if (!f) return false;
  await postJSON('/api/ring/member', { host: n.name, relay: f.relay, domain: f.domain.trim() });
  return true;
}

function ringPair(d, p) {
  const relays = p.mode === 'relay' ? [p.primary, ...p.backups] : p.candidates;
  const learn = p.learn ? sfNode('span', { class: 'muted small', title: t('ring.learn.title') }, ' ', t('ring.learn')) : '';
  const via = !p.possible ? sfNode('span', { class: 'st-warn' }, t('ring.no_relay'))
    : relays.length ? sfNode('span', {}, relays.map((r) => ringName(d, r)).join(', '), learn)
      : sfNode('span', { class: 'muted' }, t(p.learn ? 'ring.no_learner' : 'ring.no_candidate'));
  const would = p.mode === 'relay' ? sfNode('span', { class: 'st-warn' }, t('ring.would.relay')) : sfNode('span', { class: 'st-ok' }, t('ring.would.direct'));
  return [`${ringName(d, p.a)} ↔ ${ringName(d, p.b)}`, ringName(d, p.caller), ringState(p.direct), would, via, t(`ring.why.${p.why}`)];
}

async function ringPaths(content) {
  const d = await getJSON('/api/ring');
  if (!d.network) { content.replaceChildren(sfNode('p', { class: 'muted' }, t('ring.no_network'))); return; }
  const may = can('security.manage');
  const sec = (id, kids) => sfNode('section', { id: `ring-${id}`, class: 'stack', 'aria-labelledby': `ring-${id}-h` }, sfNode('h3', { id: `ring-${id}-h` }, t(`ring.${id}.h`)), ...kids);
  const toggle = may ? sfnAct(d.measure ? t('ring.measure.off') : t('ring.measure.on'), t('ring.measure.title'),
    () => postJSON('/api/ring/measure', { on: !d.measure }), 'btn sm') : null;
  const probes = infTable([t('ring.col.member'), t('ring.col.probe'), t('ring.col.written'), t('ring.col.probes'), t('ring.col.relay'), t('ring.col.domain'), ''],
    d.nodes.map((n) => [sfNode('span', {}, ringName(d, n.name), ringHow(n)), ringProbe(n), n.probe ? ringWhen(n.probe.written) : '', n.probes.map((x) => ringName(d, x)).join(', '),
      n.relay ? t('ring.yes') : t('ring.no'), n.domain || '',
      may && !n.link ? sfnAct(t('ring.member.edit'), t('ring.member.title', { name: n.name }), () => ringMember(n)) : '']));
  const matrix = d.matrix.length
    ? infTable([t('ring.col.pair'), t('ring.col.state'), t('ring.col.since'), t('ring.col.rtt'), t('ring.col.by'), t('ring.col.tested')],
      d.matrix.map((r) => [`${ringName(d, r.a)} ↔ ${ringName(d, r.b)}`, ringState(r.state), ringWhen(r.since),
        r.rtt_ms == null ? '' : t('ring.ms', { ms: r.rtt_ms }), ringName(d, r.by),
        r.stale ? sfNode('span', { class: 'st-warn' }, ringWhen(r.tested_at), ' ', t('ring.stale')) : ringWhen(r.tested_at)]))
    : sfNode('p', { class: 'muted' }, t(d.measure ? 'ring.matrix.none' : 'ring.matrix.off'));
  const pairs = d.pairs.length
    ? infTable([t('ring.col.pair'), t('ring.col.caller'), t('ring.col.direct'), t('ring.col.would'), t('ring.col.relays'), t('ring.col.why')],
      d.pairs.map((p) => ringPair(d, p)))
    : sfNode('p', { class: 'muted' }, t('ring.pairs.none'));
  const relays = (d.relays || []).length
    ? infTable([t('ring.col.member'), t('ring.col.port'), t('ring.col.kind'), t('ring.col.pair'), t('ring.col.caller'), t('ring.col.placed')],
      d.relays.map((x) => [ringName(d, x.relay), String(x.port), t(x.learn ? 'ring.kind.learn' : 'ring.kind.static'), x.pair.map((n) => ringName(d, n)).join(' ↔ '),
        x.learn ? t('ring.both_ends') : ringName(d, x.caller),
        sfNode('span', { class: x.placed ? 'st-ok' : 'st-warn' }, t(x.placed ? 'ring.placed.yes' : 'ring.placed.no'))]))
    : sfNode('p', { class: 'muted' }, t('ring.relays.none'));
  const problems = (d.problems || []).length ? sfNode('ul', { class: 'list' }, d.problems.map((x) => sfNode('li', {}, sfNode('span', { class: 'st-failed' }, x)))) : null;
  content.replaceChildren(
    sfNode('p', { class: 'muted' }, t('ring.lede', { every: d.policy.probe_every, misses: d.policy.misses })),
    sfNode('div', { class: 'row wrap' }, sfNode('span', { id: 'ring-measure', class: d.measure ? 'st-ok' : 'muted' }, t(d.measure ? 'ring.measure.is_on' : 'ring.measure.is_off')), toggle),
    sec('probes', [sfNode('p', { class: 'muted small' }, t('ring.probes.lede')), probes]),
    sec('matrix', [sfNode('p', { class: 'muted small' }, t('ring.matrix.lede')), matrix]),
    sec('pairs', [sfNode('p', { class: 'muted small' }, t('ring.pairs.lede', { down: d.policy.down_after, up: d.policy.up_after })), pairs, problems]),
    d.relaying ? sec('relays', [sfNode('p', { class: 'muted small' }, t('ring.relays.lede')), relays]) : '');
}
