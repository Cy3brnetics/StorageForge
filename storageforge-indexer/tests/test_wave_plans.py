"""Plans core, finished end to end after the re-audit of 0.6.11: `schedule run` deploys like the web's Run now, the four destructive
steps that saved with no typed confirmation, step titles from the server, the Clone form's map, skip and services, the cutover plan,
and the disk-image step's snapshot size, initramfs and fstab. Each test drives the code (the command line, the API, the generated
bash under stand-ins) and checks what it did."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from signin import sign_in

try:
    import dbfactory
except ImportError:      # run as tests.test_x from the project folder
    from tests import dbfactory
from storageforge_index import changes, cli, deploy, moves, preflight, receiving, scheduler, vault
from storageforge_index.db import Database

SECRET = 'wave plans tests secret, thrown away with its database'


@unittest.skipIf(dbfactory.PG, 'drives a SQLite file through --db, as test_cli_commands does')
class ScheduleRunCommand(unittest.TestCase):
    """`storageforge-index schedule run ID` crashed on its default path (actor_name was never imported), and once that was fixed
    it ran the items itself: no hooks, every item under the schedule's kind, no stop on failure. It now starts the same group
    the web's Run now starts."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET, 'STORAGEFORGE_DATA_DIR': str(cls.tmp),
                                               'STORAGEFORGE_RUNTIME_DIR': str(cls.tmp), 'STORAGEFORGE_BACKUP_DIR': str(cls.tmp / 'b'),
                                               'STORAGEFORGE_ARCHIVE_DIR': str(cls.tmp / 'a'), 'STORAGEFORGE_IMPORT_DIR': str(cls.tmp / 'k')})
        cls.env.start()
        cls.addClassCleanup(cls.env.stop)
        vault.KDF_DEFAULTS.update(time_cost=1, memory_kib=8192, lanes=1)
        cls.path = cls.tmp / 'index.db'
        cls.db = Database(str(cls.path))
        conn = cls.db.connect()
        cls.db.migrate(conn)
        conn.close()
        code, _, err = cls.run_cli('vault', 'init')
        assert code == 0, err

    @classmethod
    def run_cli(cls, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(['--db', str(cls.path), *args])
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
                if not isinstance(exc.code, int):
                    print(exc.code, file=err)
        return code, out.getvalue(), err.getvalue()

    def add(self, name):
        code, out, err = self.run_cli('schedule', 'add', '--name', name, '--host', 'nas01', '--cron', '0 2 * * *',
                                      '--type', 'command', '--ref', 'true', '--json')
        self.assertEqual(code, 0, err)
        made = json.loads(out)['schedule']
        sid = made.get('schedule_id', made.get('id'))
        self.addCleanup(self.forget, sid)
        return sid

    def forget(self, sid):
        with contextlib.closing(self.db.connect()) as c:
            c.execute("DELETE FROM deployed WHERE kind = 'schedules' AND ref = :r", {'r': str(sid)})
            c.execute('DELETE FROM schedules WHERE schedule_id = :s', {'s': sid})

    def fake_run(self, fail_kinds=()):
        """deploy.run as the engine calls it, filling in its queued row the way the real one does, without any host."""
        calls = []

        def run(db, host, script, args=(), *, kind, ref=None, mode='report', run_id=None, **_):
            calls.append({'host': host, 'args': list(args), 'kind': kind, 'ref': ref, 'script': script})
            status = 'failed' if kind in fail_kinds else 'ok'
            with contextlib.closing(db.connect()) as c:
                c.execute("UPDATE deploy_runs SET status = :s, exit_code = :e, output = 'stand-in', finished_at = started_at "
                          'WHERE run_id = :r', {'s': status, 'e': 1 if status == 'failed' else 0, 'r': run_id})
            return {'status': status, 'host': host, 'run_id': run_id, 'exit_code': 1 if status == 'failed' else 0}
        return run, calls

    def patched(self, run, extra=None):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(deploy, 'run', run))
        stack.enter_context(mock.patch.object(deploy, 'ready', lambda conn, host: True))
        stack.enter_context(mock.patch.object(preflight, 'blockers', lambda conn, hosts, kind: []))
        if extra:
            stack.enter_context(extra)
        return stack

    def test_a_run_deploys_to_the_schedules_host_and_records_the_install(self):
        sid = self.add('wave-run')
        with contextlib.closing(self.db.connect()) as c:
            before = c.scalar('SELECT auth_token_hash FROM schedules WHERE schedule_id = :s', {'s': sid})
        run, calls = self.fake_run()
        with self.patched(run):
            code, out, err = self.run_cli('schedule', 'run', str(sid), '--json')
        self.assertEqual(code, 0, err)
        self.assertEqual([(c['host'], c['args'], c['kind'], c['ref']) for c in calls], [('nas01', ['--run'], 'schedules', str(sid))])
        res = json.loads(out)
        self.assertTrue(res['ok'])
        self.assertEqual([r['status'] for r in res['runs']], ['ok'])
        with contextlib.closing(self.db.connect()) as c:
            # the controller knows the timer is on the host: a delete is refused, and the host holds the token the run carried
            self.assertEqual([d['host'] for d in scheduler.installed(c)[str(sid)]], ['nas01'])
            row = c.one('SELECT auth_token_hash, pending_token_hash FROM schedules WHERE schedule_id = :s', {'s': sid})
            self.assertIsNone(row['pending_token_hash'])
            self.assertNotEqual(row['auth_token_hash'], before)
            token = re.search(r"printf '%s\\n' (\w+) >/etc/storageforge/scheduler/\d+\.token", calls[0]['script']).group(1)
            self.assertEqual(row['auth_token_hash'], hashlib.sha256(token.encode()).hexdigest())
            with self.assertRaises(scheduler.StillDeployed):
                scheduler.delete_schedule(c, sid, 'test')

    def test_a_failed_key_delivery_stops_the_run_and_keeps_its_own_kind(self):
        sid = self.add('wave-run-keys')
        delivery = {'host': 'backup01', 'script': 'echo key', 'kind': 'receiving', 'ref': f's{sid}', 'mode': 'apply'}
        run, calls = self.fake_run(fail_kinds=('receiving',))
        with self.patched(run, mock.patch.object(receiving, 'items', lambda *a, **k: ([delivery], []))):
            code, out, err = self.run_cli('schedule', 'run', str(sid), '--json')
        self.assertEqual(code, 1)
        self.assertEqual([(c['host'], c['kind'], c['ref']) for c in calls], [('backup01', 'receiving', f's{sid}')])
        res = json.loads(out)
        self.assertFalse(res['ok'])
        self.assertEqual([(r['host'], r['status']) for r in res['runs']], [('backup01', 'failed'), ('nas01', 'skipped')])
        with contextlib.closing(self.db.connect()) as c:
            self.assertNotIn(str(sid), scheduler.installed(c))

    def test_a_host_without_deploy_access_is_named(self):
        sid = self.add('wave-run-ready')
        run, calls = self.fake_run()
        with mock.patch.object(deploy, 'run', run), mock.patch.object(deploy, 'ready', lambda conn, host: False):
            code, _, err = self.run_cli('schedule', 'run', str(sid))
        self.assertEqual(code, 1)
        self.assertIn('set up deploy access first on: nas01', err)
        self.assertEqual(calls, [])



try:
    import test_backup_jobs
    from test_backup_step import step as backup_step
except ImportError:
    from tests import test_backup_jobs
    from tests.test_backup_step import step as backup_step


class MoveScheduleWithBackups(test_backup_jobs.Base):
    """A Moves plan's backup steps are skipped by its script, which still ends 'done': a schedule of it would back up nothing and
    report success. The scheduler refuses one at save, for a local and a host-kind repository, and keeps taking other move plans."""

    def schedule(self, pid, host='nas01'):
        return scheduler.create_schedule(self.conn, {'name': f'move-{pid}-{host}', 'host': host, 'cron_expr': '0 3 * * *',
                                                     'task_type': 'move', 'task_ref': str(pid)}, 'test')

    def test_backup_steps_are_refused_and_a_copy_plan_is_taken(self):
        for kind in ('local', 'host'):
            pid = self.save(backup_step(kind=kind))['id']
            for host in ('nas01', 'backup01'):
                with self.assertRaisesRegex(ValueError, 'backup steps, which run as jobs'):
                    self.schedule(pid, host)
        mixed = self.save({'method': 'copy', 'src': {'host': 'nas01', 'path': '/srv/photos'}, 'dst': {'host': 'nas01', 'path': '/mnt/backup/copy'}},
                          backup_step())['id']
        with self.assertRaisesRegex(ValueError, 'backup steps'):
            self.schedule(mixed)
        copy = self.save({'method': 'copy', 'src': {'host': 'nas01', 'path': '/srv/photos'}, 'dst': {'host': 'nas01', 'path': '/mnt/backup/copy'}})['id']
        made, _ = self.schedule(copy)
        self.assertEqual(made['task_ref'], str(copy))
        # the picker greys out what the server refuses
        listed = {p['id']: p['methods'] for p in moves.list_plans(self.conn)}
        self.assertIn('backup', listed[mixed])
        self.assertEqual(listed[copy], ['copy'])



try:
    from test_backup_step import _host
    from test_platform import sample_params
except ImportError:
    from tests.test_backup_step import _host
    from tests.test_platform import sample_params

FOUR = {'os-remove': ({'name': 'nas-fedora'}, 'nas-fedora'),
        'vm-revert': ({'name': 'web01', 'snapshot': 'before', 'start': False}, 'web01'),
        'workload-remove': ({'runtime': 'docker', 'name': 'web'}, 'web'),
        'zfs-rollback': ({'dataset': 'tank/data', 'snapshot': 'before'}, 'before')}


class DestructiveConfirmOnSave(unittest.TestCase):
    """os-remove, vm-revert, workload-remove and zfs-rollback saved with no typed confirmation. Now every destructive step needs
    its target typed again when a plan is saved, and a plan saved before (with none) still deploys, scripts and keeps its hash."""

    def setUp(self):
        from storageforge_index import changes
        self.changes = changes
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-wave-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        _host(self.conn, 'nas', '10.0.0.5')

    def plan(self, kind, params, name='p'):
        return {'name': name, 'tasks': [{'type': kind, 'host': 'nas', 'params': params}]}

    def test_the_four_are_refused_without_their_target_typed_and_saved_with_it(self):
        for kind, (params, target) in FOUR.items():
            with self.subTest(kind):
                self.assertTrue(self.changes.TYPES[kind]['destructive'])
                for confirm in (None, '', 'something else'):
                    p = dict(params, **({} if confirm is None else {'confirm': confirm}))
                    with self.assertRaisesRegex(ValueError, f'type {target} again in the confirm field'):
                        self.changes.save_plan(self.conn, self.plan(kind, p, f'{kind} {confirm}'), 'test', typed=True)
                pid = self.changes.save_plan(self.conn, self.plan(kind, dict(params, confirm=target), kind), 'test', typed=True)
                self.assertEqual(self.changes.get_plan(self.conn, pid)['tasks'][0]['params']['confirm'], target)

    def test_no_destructive_step_saves_without_a_confirmation(self):
        kinds = sorted(k for k, spec in self.changes.TYPES.items() if spec.get('destructive'))
        self.assertTrue(set(FOUR) <= set(kinds))
        for kind in kinds:
            with self.subTest(kind):
                try:
                    params = sample_params(self.changes.TYPES[kind])
                except KeyError:      # a field kind test_platform has no sample for yet
                    params = {f['name']: 'a1' for f in self.changes.TYPES[kind]['fields']}
                params.pop('confirm', None)
                with self.assertRaisesRegex(ValueError, 'confirm|again'):
                    self.changes.normalize(self.plan(kind, params), saving=True)

    def test_a_plan_saved_before_still_deploys_scripts_and_keeps_its_hash(self):
        for kind, (params, _) in FOUR.items():
            with self.subTest(kind):
                body = self.plan(kind, params, f'old {kind}')
                hash_before = self.changes.plan_hash(body)
                self.conn.execute('INSERT INTO change_plans (name, body_json, created_at, updated_at) VALUES (:n, :b, 1, 1)',
                                  {'n': body['name'], 'b': json.dumps(body)})
                pid = self.conn.scalar('SELECT plan_id FROM change_plans WHERE name = :n', {'n': body['name']})
                stored = self.changes.get_plan(self.conn, pid)
                self.assertEqual(self.changes.plan_hash(stored), hash_before)
                # the confirm field is newer than the plan: left empty it is not part of the hash, so a deploy is not "changed"
                normalized = self.changes.normalize(stored)
                self.assertEqual(normalized['tasks'][0]['params']['confirm'], '')
                without = {**normalized, 'tasks': [{**t, 'params': {k: v for k, v in t['params'].items() if k != 'confirm'}} for t in normalized['tasks']]}
                self.assertEqual(self.changes.plan_hash(normalized), self.changes.plan_hash(without))
                script = self.changes.script(self.conn, stored)
                self.assertIn(f't_{kind.replace("-", "_")}', script)
                self.assertEqual(subprocess.run(['bash', '-n'], input=script.encode(), capture_output=True).returncode, 0)
                items = self.changes.deploy_items(self.db, self.conn, stored, 'report', 'test')
                self.assertEqual([it['host'] for it in items], ['nas'])
                self.assertIn('tasks', self.changes.ansible(self.conn, stored))

    def test_the_routes_ask_for_it_and_an_old_plan_keeps_its_unchanged_step(self):
        from storageforge_index import server, users
        users.create(self.conn, 'alice', 'a long enough password')
        client = server.create_app(server.App(self.db), 's' * 48).test_client()
        sign_in(client, 'alice')
        params, target = FOUR['zfs-rollback']
        r = client.post('/api/changes', json=self.plan('zfs-rollback', params, 'new'))
        self.assertEqual(r.status_code, 400)
        self.assertIn(f'type {target} again', r.json['error'])
        self.assertEqual(client.post('/api/changes', json=self.plan('zfs-rollback', dict(params, confirm=target), 'new')).status_code, 201)
        # a plan saved before the four asked: saved again from code it keeps its tasks; edited through the page, only a changed step asks
        old = self.plan('zfs-rollback', params, 'old')
        self.conn.execute('INSERT INTO change_plans (name, body_json, created_at, updated_at) VALUES (:n, :b, 1, 1)', {'n': 'old', 'b': json.dumps(old)})
        pid = self.conn.scalar("SELECT plan_id FROM change_plans WHERE name = 'old'")
        self.changes.save_plan(self.conn, old, 'test', pid)
        stored = self.changes.get_plan(self.conn, pid)
        more = {**stored, 'tasks': stored['tasks'] + [{'type': 'dir', 'host': 'nas', 'params': {'path': '/srv/new'}}]}
        self.assertEqual(client.put(f'/api/changes/{pid}', json=more).status_code, 200, 'another step added: the old one is left as it is')
        changed = {**more, 'tasks': [{**more['tasks'][0], 'params': {'dataset': 'tank/data', 'snapshot': 'other'}}] + more['tasks'][1:]}
        r = client.put(f'/api/changes/{pid}', json=changed)
        self.assertEqual(r.status_code, 400)
        self.assertIn('type other again', r.json['error'])

    def test_the_os_page_and_the_rollback_stager_pass_the_typed_value(self):
        from storageforge_index import osoffer, secplus
        with self.assertRaisesRegex(ValueError, 'type nas-fedora again'):
            osoffer.stage(self.conn, {'kind': 'remove', 'host': 'nas', 'name': 'nas-fedora'}, 'test')
        self.assertEqual(self.conn.scalar('SELECT count(*) FROM change_plans'), 0, 'a refusal saves nothing')
        osoffer.stage(self.conn, {'kind': 'remove', 'host': 'nas', 'name': 'nas-fedora', 'confirm': 'nas-fedora'}, 'test')
        with self.assertRaisesRegex(ValueError, 'type before again'):
            secplus.stage_rollback(self.conn, {'host': 'nas', 'snapshot': 'tank/data@before'}, 'test')
        got = secplus.stage_rollback(self.conn, {'host': 'nas', 'snapshot': 'tank/data@before', 'confirm': 'before'}, 'test')
        task = self.changes.get_plan(self.conn, got['plan_id'])['tasks'][0]
        self.assertEqual((task['type'], task['params']), ('zfs-rollback', {'dataset': 'tank/data', 'snapshot': 'before', 'confirm': 'before'}))



try:
    import test_clone
except ImportError:
    from tests import test_clone

STATIC = Path(__file__).resolve().parent.parent / 'storageforge_index' / 'static'
# The Clone form of changes.js, run by node against a small DOM: the real sfNode, taskTitle, cloneForm and cloneReportView,
# cut out of the shipped files, with the requests answered from what the real API returned.
CLONE_HARNESS = r"""
const fs = require('fs');
const [kernel, changes, scenario] = [fs.readFileSync(process.argv[2], 'utf8'), fs.readFileSync(process.argv[3], 'utf8'), JSON.parse(fs.readFileSync(process.argv[4], 'utf8'))];
const cut = (src, start, end) => { const i = src.indexOf(start); const j = src.indexOf(end, i + start.length); if (i < 0 || j < 0) throw new Error('not found: ' + start); return src.slice(i, j); };
class E {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.listeners = {}; this.dataset = {}; this.className = ''; this._text = null;
    this.checked = false; this.disabled = false; this.type = ''; this.hidden = false; this.spellcheck = true; this._value = undefined; }
  append(...k) { this._text = null; for (const x of k) this.children.push(x); }
  prepend(...k) { this.children.unshift(...k); }
  replaceChildren(...k) { this.children = []; this._text = null; this.append(...k); }
  get textContent() { return this._text != null ? this._text : this.children.map((c) => (typeof c === 'string' ? c : c.textContent)).join(''); }
  set textContent(v) { this._text = String(v); this.children = []; }
  get value() { return this._value !== undefined ? this._value : this.tagName === 'SELECT' ? (this.options[0] || {}).value || '' : ''; }
  set value(v) { this._value = String(v); }
  get options() { return this.children.filter((c) => c.tagName === 'OPTION' || c.tagName === 'OPTGROUP'); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k]; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  async fire(t) { for (const f of this.listeners[t] || []) await f({ preventDefault() {}, target: this }); }
  focus() {}
}
const all = (e) => [e, ...e.children.filter((c) => typeof c !== 'string').flatMap(all)];
global.document = { createElement: (t) => new E(t) };
global.Option = function (label, value) { const o = new E('option'); o.append(label); o.value = value === undefined ? label : value; return o; };
const host = new E('select'); host.append(new Option('', ''), new Option('web-01', 'web-01'), new Option('web-copy', 'web-copy'));
const summary = new E('div');
global.$ = (sel) => ({ '#host': host, '#summary': summary })[sel];
global.showTab = () => {};
global.text = (tag, s, cls) => { const e = document.createElement(tag); e.textContent = s; if (cls) e.className = cls; return e; };
global.button = (label, fn, cls) => { const b = text('button', label, cls); b.type = 'button'; b.addEventListener('click', fn); return b; };
global.confirmDialog = async () => false; global.formDialog = async () => null;
const posts = [];
global.postJSON = async (url, body) => { posts.push({ url, body }); const r = scenario.answers[url]; if (!r) throw new Error('no answer for ' + url); return { json: async () => r }; };
global.getJSON = async (url) => { posts.push({ url }); return scenario.answers[url.split('?')[0]]; };
global.CH = { types: {} };
eval(cut(kernel, 'function sfNode(', '\nlet sfSeq') + '\nglobal.el = sfNode;\n'
  + cut(changes, 'function taskTitle(t) {', '\nconst tasksOn') + '\nglobal.taskTitle = taskTitle;\n'
  + cut(changes, 'async function cloneForm(source) {', '\n/* What clone.report') + '\nglobal.cloneForm = cloneForm;\n'
  + cut(changes, 'function cloneReportView(r) {', '\n/* ── Partition manager') + '\nglobal.cloneReportView = cloneReportView;\n');
(async () => {
  await cloneForm('web-01');
  const labels = all(summary).filter((e) => e.tagName === 'LABEL');
  const field = (start) => { const l = labels.find((x) => x.children[0] && x.children[0].tagName === 'SPAN' && x.children[0].textContent.startsWith(start)); if (!l) throw new Error('no field ' + start); return l.children[1]; };
  const btn = (name) => all(summary).find((e) => e.tagName === 'BUTTON' && e.textContent === name);
  field('Onto').value = 'web-copy';
  for (const [k, v] of Object.entries(scenario.fill || {})) field(k).value = v;
  await btn(scenario.click || 'Preview').fire('click');
  const out = summary.children[0].children[summary.children[0].children.length - 1];
  console.log(JSON.stringify({
    posts,
    fields: labels.filter((l) => l.children[0] && l.children[0].tagName === 'SPAN').map((l) => [l.children[0].textContent, l.children[1].getAttribute('placeholder') || '']),
    ticks: labels.filter((l) => l.className === 'check').map((l) => [l.textContent, l.children[0].checked]),
    tags: all(out).map((e) => e.tagName), headings: all(out).filter((e) => /^H[34]$/.test(e.tagName)).map((e) => e.textContent),
    items: all(out).filter((e) => e.tagName === 'LI').map((e) => e.textContent), pre: all(out).filter((e) => e.tagName === 'PRE').map((e) => e.textContent),
    out: out.textContent,
  }));
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""


class CloneBase(test_clone.Db):
    """test_clone's two hosts, web-01 with a systemd service list, and a signed-in API client."""

    def setUp(self):
        super().setUp()
        from storageforge_index import server, users
        users.create(self.conn, 'alice', 'a long enough password')
        self.client = server.create_app(server.App(self.db), 's' * 48).test_client()
        sign_in(self.client, 'alice')
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'web-01'")
        inv = test_clone.loads(self.conn.scalar('SELECT inventory_json FROM hosts WHERE host_id = :h', {'h': hid}))
        inv['services'] = {'init': 'systemd', 'enabled': [{'unit': 'borgmatic.timer', 'preset': 'enabled'}, {'unit': 'nginx.service', 'preset': 'enabled'}]}
        self.conn.execute('UPDATE hosts SET inventory_json = :i WHERE host_id = :h', {'i': json.dumps(inv), 'h': hid})

    def page(self, answers, fill=None, click='Preview'):
        d = Path(self.tmp)
        (d / 'scenario.json').write_text(json.dumps({'answers': answers, 'fill': fill or {}, 'click': click}))
        (d / 'harness.js').write_text(CLONE_HARNESS)
        r = subprocess.run(['node', str(d / 'harness.js'), str(STATIC / 'kernel.js'), str(STATIC / 'changes.js'), str(d / 'scenario.json')],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def preview(self, body):
        r = self.client.post('/api/clone/preview', json=body)
        self.assertEqual(r.status_code, 200, r.json)
        return r.json

    def kinds(self, built):
        return [t['type'] for t in built['plans']['changes']['tasks']]


class CloneForm(CloneBase):
    """The Clone form's map, skip and services controls, and its host comparison: what the page sends, what the API makes of it,
    and what the page shows from the answer."""

    def test_the_defaults_carry_services_and_the_labels_say_what_the_fields_do(self):
        got = self.page({})
        body = got['posts'][0]['body']
        self.assertIs(body['services'], True, 'the box starts ticked, as the API and the command line default')
        self.assertNotIn('skip', body)
        self.assertIn(['Systemd services', True], got['ticks'])
        fields = dict(got['fields'])
        self.assertEqual(fields['Leave out packages (optional)'], 'e.g. vim, docker-ce')
        mount_label = next(k for k in fields if k.startswith('Put mounts on target disks'))
        self.assertEqual(fields[mount_label], '/srv=/dev/sdb, /data=/dev/nvme1n1')
        self.assertFalse(any('Remap paths' in k or 'Skip items' in k for k in fields))
        # what the API makes of that body: the services step is there, and it is not without the box
        self.assertIn('services', self.kinds(self.preview(body)))
        self.assertNotIn('services', self.kinds(self.preview({**body, 'services': False})))
        self.assertIn('services', self.kinds(self.preview({k: v for k, v in body.items() if k != 'services'})))

    def test_skip_and_map_as_typed_reach_a_plan_that_saves(self):
        got = self.page({}, fill={'Leave out packages': 'vim,  nfs-kernel-server', 'Put mounts on target disks': '/srv/data=/dev/vdb'})
        body = got['posts'][0]['body']
        self.assertEqual(body['skip'], 'vim,nfs-kernel-server')
        self.assertEqual(body['map'], {'/srv/data': '/dev/vdb'})
        built = self.preview(body)
        pk = next(t for t in built['plans']['changes']['tasks'] if t['type'] == 'packages')
        self.assertEqual(pk['params']['skip'], 'vim,nfs-kernel-server')
        # the page lists the steps with the server's titles, the ones it has no words of its own for too
        shown = self.page({'/api/clone/preview': built}, fill={'Leave out packages': 'vim,  nfs-kernel-server', 'Put mounts on target disks': '/srv/data=/dev/vdb'})
        for t in built['plans']['changes']['tasks']:
            self.assertEqual(t['title'], changes.title(t))
            self.assertTrue(any(item.startswith(t['title']) for item in shown['items']), (t['title'], shown['items']))
        ids = sorted({r['id'] for r in built['risks'] if r['level'] in ('crit', 'warn')})
        for skip, want in ((['vim'], 'vim'), ('vim', 'vim'), ('vim, docker-ce', 'vim,docker-ce')):
            with self.subTest(skip=skip):
                r = self.client.post('/api/clone', json={**body, 'skip': skip, 'accept': ids})
                self.assertEqual(r.status_code, 201, r.json)
                saved = changes.get_plan(self.conn, r.json['saved']['changes'])
                self.assertEqual(next(t for t in saved['tasks'] if t['type'] == 'packages')['params']['skip'], want)
                for pid in r.json['saved'].values():
                    self.conn.execute('DELETE FROM change_plans WHERE plan_id = :p', {'p': pid})
                    self.conn.execute('DELETE FROM move_plans WHERE plan_id = :p', {'p': pid})
        self.assertEqual(self.client.post('/api/clone/preview', json={**body, 'skip': {'vim': 1}}).status_code, 400)

    def test_map_takes_a_disk_and_says_so_when_given_a_path(self):
        base = {'source': 'web-01', 'target': 'web-copy'}
        self.assertEqual(self.client.post('/api/clone/preview', json={**base, 'map': {'/srv/data': '/dev/vdb'}}).status_code, 200)
        r = self.client.post('/api/clone/preview', json={**base, 'map': {'/srv/data': '/srv/new'}})
        self.assertEqual(r.status_code, 400)
        self.assertIn('no disk /srv/new', r.json['error'])

    def test_compare_hosts_shows_what_the_report_holds(self):
        rep = self.client.get('/api/clone/report?source=web-01&target=web-copy')
        self.assertEqual(rep.status_code, 200)
        self.assertEqual(sorted(rep.json), ['config_diffs', 'packages', 'services_excluded', 'services_expected', 'source', 'target'])
        got = self.page({'/api/clone/report': rep.json}, click='Compare hosts')
        self.assertEqual(got['headings'], ['Comparison: web-01 → web-copy', 'Packages', 'Configuration changes on web-copy', 'Services'])
        self.assertEqual(got['pre'], [], 'no raw dump of the answer')
        self.assertTrue(any('The copy starts (2): borgmatic.timer, nginx.service' == i for i in got['items']), got['items'])
        # a report with packages to compare and a config change lists them by name
        fake = {**rep.json, 'packages': {'comparable': True, 'same_distro': True, 'only_a': ['mydeb', 'vim'], 'only_b': [], 'both': 3,
                                         'flatpak_only_a': ['org.gimp.GIMP'], 'snap_only_a': [], 'repos_only_a': []},
                'config_diffs': [{'name': '/etc/exports', 'lines': ['-/old *(ro)', '+/srv/data 10.0.0.0/24(rw)'], 'more': 0}],
                'services_excluded': [{'unit': 'getty@tty1.service', 'why': 'the machine\'s own'}]}
        got = self.page({'/api/clone/report': fake}, click='Compare hosts')
        self.assertIn('Only on web-01 (2): mydeb, vim', got['items'])
        self.assertIn('Flatpak apps only on web-01: org.gimp.GIMP', got['items'])
        self.assertIn("Left out: getty@tty1.service, the machine's own", got['items'])
        self.assertEqual(got['pre'], ['-/old *(ro)\n+/srv/data 10.0.0.0/24(rw)'])



TITLE_HARNESS = r"""
const fs = require('fs');
const [changes, scenario] = [fs.readFileSync(process.argv[2], 'utf8'), JSON.parse(fs.readFileSync(process.argv[3], 'utf8'))];
const cut = (src, start, end) => { const i = src.indexOf(start); const j = src.indexOf(end, i + start.length); if (i < 0 || j < 0) throw new Error('not found: ' + start); return src.slice(i, j); };
global.CH = { types: scenario.types };
eval(cut(changes, 'function taskTitle(t) {', '\nconst tasksOn').replace('CH.titles = new Map();', 'CH.titles = new Map(); global.chLearnTitles = chLearnTitles;') + '\nglobal.taskTitle = taskTitle;\n');
// what loadChanges does with GET /api/changes/<id>, then a check's answer for an edited task
const got = scenario.plan;
const titles = got.tasks.map((t) => t.title);
got.tasks = got.tasks.map(({ title, ...t }) => t);
const before = got.tasks.map(taskTitle);
chLearnTitles(got.tasks, titles);
const loaded = got.tasks.map(taskTitle);
const edited = { ...got.tasks[0], params: { ...got.tasks[0].params, snapshot: 'other' } };
const afterEdit = taskTitle(edited);
chLearnTitles([edited], [scenario.checked]);
console.log(JSON.stringify({ before, loaded, afterEdit, afterCheck: taskTitle(edited), saved_back: Object.keys(got.tasks[0]) }));
"""


class StepTitles(unittest.TestCase):
    """73 step types had no title in the page's own map, so plan cards showed only the type's label. The plan read from the server
    and a check's answer now carry each step's title, and the page shows it for the params it was made for."""

    def setUp(self):
        from storageforge_index import server, users
        self.tmp = Path(tempfile.mkdtemp(prefix='sf-wave-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        users.create(self.conn, 'alice', 'a long enough password')
        self.client = server.create_app(server.App(self.db), 's' * 48).test_client()
        sign_in(self.client, 'alice')

    def test_every_step_type_has_its_own_title_from_the_server(self):
        for kind, spec in changes.TYPES.items():
            with self.subTest(kind):
                try:
                    params = sample_params(spec)
                except KeyError:      # a field kind test_platform has no sample for yet: any word gives a title
                    params = {f['name']: 'a1' for f in spec['fields']}
                t = {'type': kind, 'host': 'nas', 'params': params}
                got = changes.titled({'name': 'p', 'tasks': [t]})['tasks'][0]['title']
                self.assertEqual(got, changes.title(t))
                self.assertTrue(got)

    def test_the_plan_route_titles_each_task_and_the_page_shows_it(self):
        pid = changes.save_plan(self.conn, {'name': 'roll back', 'tasks': [
            {'type': 'zfs-rollback', 'host': 'nas', 'params': {'dataset': 'tank/data', 'snapshot': 'before', 'confirm': 'before'}},
            {'type': 'dir', 'host': 'nas', 'params': {'path': '/srv/new'}}]}, 'test')
        stored = changes.get_plan(self.conn, pid)
        r = self.client.get(f'/api/changes/{pid}')
        self.assertEqual(r.status_code, 200)
        self.assertEqual([t['title'] for t in r.json['tasks']], ['Roll tank/data back to @before', 'Create folder /srv/new'])
        self.assertNotIn('title', stored['tasks'][0], 'the stored plan, whose hash covers its tasks, is not changed')
        self.assertEqual(changes.plan_hash(stored), changes.plan_hash(changes.get_plan(self.conn, pid)))
        # a check answers with the same words
        check = self.client.post('/api/changes/check', json={'name': 'c', 'tasks': [{'type': 'zfs-rollback', 'host': 'nas', 'params': {'dataset': 'tank/data', 'snapshot': 'other', 'confirm': 'other'}}]})
        checked = check.json['tasks'][0]['title']
        self.assertEqual(checked, 'Roll tank/data back to @other')
        types = self.client.get('/api/changes/types').json['types']
        (self.tmp / 'scenario.json').write_text(json.dumps({'types': types, 'plan': r.json, 'checked': checked}))
        (self.tmp / 'titles.js').write_text(TITLE_HARNESS)
        out = subprocess.run(['node', str(self.tmp / 'titles.js'), str(STATIC / 'changes.js'), str(self.tmp / 'scenario.json')], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        got = json.loads(out.stdout)
        self.assertEqual(got['before'][0], 'Roll back to a snapshot', 'zfs-rollback has no words in the page: only the label, before')
        self.assertEqual(got['loaded'], ['Roll tank/data back to @before', 'Create folder /srv/new'])
        self.assertEqual(got['afterEdit'], 'Roll back to a snapshot', 'an edited step never shows the title of what was there before')
        self.assertEqual(got['afterCheck'], 'Roll tank/data back to @other')
        self.assertNotIn('title', got['saved_back'])



class Cutover(CloneBase):
    """The cutover was one task and a checklist. It is now the plans in the order they run: stop the source's services, the copy's
    files plan again for the last delta, then start the services on the target, with the rename, the address and the rekey last."""

    def test_the_cutover_stops_the_source_then_syncs_then_starts_the_target(self):
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'web-01'")
        inv = test_clone.loads(self.conn.scalar('SELECT inventory_json FROM hosts WHERE host_id = :h', {'h': hid}))
        inv['services']['enabled'].append({'unit': 'sshd.service', 'preset': 'enabled'})       # how the host is reached: never stopped from here
        self.conn.execute('UPDATE hosts SET inventory_json = :i WHERE host_id = :h', {'i': json.dumps(inv), 'h': hid})
        body = {'source': 'web-01', 'target': 'web-copy', 'files': 'all', 'mode': 'migrate'}
        ids = sorted({r['id'] for r in self.preview(body)['risks'] if r['level'] in ('crit', 'warn')})
        saved = self.client.post('/api/clone', json={**body, 'accept': ids}).json['saved']
        r = self.client.post('/api/clone/cutover', json={'source': 'web-01', 'target': 'web-copy'})
        self.assertEqual(r.status_code, 201, r.json)
        order = r.json['order']
        self.assertEqual([o['kind'] for o in order], ['changes', 'moves', 'changes'])
        stop = changes.get_plan(self.conn, order[0]['id'])
        self.assertEqual([(t['type'], t['host'], t['params']['unit'], t['params']['state']) for t in stop['tasks']],
                         [('unit-state', 'web-01', 'nginx.service', 'stopped')])
        self.assertEqual(order[1]['id'], saved['files'], 'the delta sync is the files plan the copy saved')
        final = changes.get_plan(self.conn, order[2]['id'])
        self.assertEqual(order[2]['id'], r.json['plan_id'])
        self.assertEqual([(t['type'], t['host']) for t in final['tasks']], [('services', 'web-copy')])
        notes = final['notes']
        self.assertLess(notes.index(f'#{order[0]["id"]}'), notes.index(f'#{order[1]["id"]}'))
        self.assertIn('hostnamectl set-hostname web-01-old', notes)
        self.assertIn('on web-01: systemctl stop borgmatic.timer', notes)
        self.assertIn('hosts rekey web-01', notes)
        for plan in (stop, final):
            script = changes.script(self.conn, plan)
            self.assertEqual(subprocess.run(['bash', '-n'], input=script.encode(), capture_output=True).returncode, 0)
        self.assertEqual([i['level'] for t in changes.check(self.conn, stop)['tasks'] for i in t['items'] if i['level'] == 'crit'], [])
        # staged again, it replaces its plans rather than failing on their names
        again = self.client.post('/api/clone/cutover', json={'source': 'web-01', 'target': 'web-copy'}).json
        self.assertEqual([o['id'] for o in again['order']], [o['id'] for o in order])

    def test_without_a_files_plan_or_systemd_the_notes_say_what_is_by_hand(self):
        hid = self.conn.scalar("SELECT host_id FROM hosts WHERE hostname = 'web-01'")
        inv = test_clone.loads(self.conn.scalar('SELECT inventory_json FROM hosts WHERE host_id = :h', {'h': hid}))
        inv['services'] = {'init': 'openrc', 'enabled': [{'unit': 'nginx', 'runlevel': 'default'}]}
        self.conn.execute('UPDATE hosts SET inventory_json = :i WHERE host_id = :h', {'i': json.dumps(inv), 'h': hid})
        r = self.client.post('/api/clone/cutover', json={'source': 'web-01', 'target': 'web-copy'}).json
        self.assertEqual([o['kind'] for o in r['order']], ['changes'])
        self.assertIn('Stop the services on web-01 by hand first', r['plan']['notes'])
        self.assertIn('No files plan of a copy from web-01 to web-copy was found', r['plan']['notes'])


SHELLCHECK = (shutil.which('shellcheck') or shutil.which('shellcheck', path=str(Path(sys.executable).parent))
              or next((str(p / '.venv' / 'bin' / 'shellcheck') for p in Path(__file__).resolve().parents if (p / '.venv' / 'bin' / 'shellcheck').exists()), None))
TOOLS = ('bash', 'sh', 'mkdir', 'dirname', 'mv', 'rm', 'cat', 'grep', 'sed', 'awk', 'tail', 'head', 'numfmt', 'touch', 'tr', 'env')
DISK_HARNESS = r"""
set -u
ok() { echo "ok: $*"; }; missing() { echo "missing: $*"; }; conflict() { echo "conflict: $*"; }; info() { echo "info: $*"; }
act() { echo "act: $*"; ((APPLY)); }; try() { "$@" || { conflict "failed: $*"; return 1; }; }
human() { numfmt --to=iec-i --suffix=B "${1:-0}" 2>/dev/null || echo "$1 B"; }
STAMP=20261203-120000
"""


class DiskImage(unittest.TestCase):
    """The disk-image step under stand-ins for lvs, vgs, lvcreate, qemu-img, virt-customize and the image's own tools: the snapshot is
    sized from the volume and the room in its group, a failed or impossible fix-up is said, and fstab moves to UUID=."""

    def setUp(self):
        from storageforge_index import steps_clone
        self.steps_clone = steps_clone
        self.d = Path(tempfile.mkdtemp(prefix='sf-img-'))
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin, self.guest, self.log = self.d / 'bin', self.d / 'guest', self.d / 'calls'
        self.bin.mkdir()
        (self.guest / 'etc').mkdir(parents=True)
        self.log.write_text('')
        for t in TOOLS:          # nothing of this machine's own lvm, qemu or guestfs tools is ever found
            real = shutil.which(t)
            if real:
                (self.bin / t).symlink_to(real)
        self.stub('qemu-img', f'echo "qemu-img $*" >>{self.log}; for a; do last=$a; done; touch -- "$last"')
        self.stub('lvremove', f'echo "lvremove $*" >>{self.log}')
        self.stub('lvcreate', f'echo "lvcreate $*" >>{self.log}')

    def stub(self, name, body):
        p = self.bin / name
        p.write_text('#!/bin/bash\n' + body + '\n')
        p.chmod(0o755)

    def lvm(self, size, extent=4 << 20, free_extents=25600, pool=''):
        self.stub('lvs', f'case "$*" in *vg_name,lv_name,lv_size,pool_lv*) echo "  vg0 root {size} {pool}" ;; *) echo "  root" ;; esac')
        self.stub('vgs', f'echo "  {extent} {free_extents}"')

    def guest_tools(self, *tools, uuids=('1111-aaaa',)):
        """virt-customize as the image would run it: the command in sh, with /etc/ inside the image, and the image's own tools."""
        gbin = self.d / 'gbin'
        gbin.mkdir(exist_ok=True)
        for t in tools:
            (gbin / t).write_text(f'#!/bin/bash\necho "{t} $*" >>{self.log}\n')
            (gbin / t).chmod(0o755)
        known = ' '.join(uuids)
        (gbin / 'blkid').write_text(f'#!/bin/bash\nfor u in {known}; do [[ $1 == -U && $2 == "$u" ]] && {{ echo /dev/sda1; exit 0; }}; done\nexit 2\n')
        (gbin / 'blkid').chmod(0o755)
        body = (f'echo "virt-customize $1 $2 $3" >>{self.log}\n'
                'cmd=${4//\\/etc\\//' + str(self.guest) + '/etc/}\n'
                f'PATH={gbin}:{self.bin} sh -c "$cmd"')
        self.stub('virt-customize', body)

    def run_step(self, src='/dev/vg0/root', fix_boot='1', apply=True):
        dest = self.d / 'out' / 'img.qcow2'
        script = DISK_HARNESS + f'APPLY={int(apply)}\n' + self.steps_clone.PHASE7_BASH + f'\nt_disk_image {src} {dest} qcow2 {fix_boot}\n'
        r = subprocess.run([str(self.bin / 'bash'), '-c', script], capture_output=True, text=True, timeout=60, env={'PATH': str(self.bin)})
        return r.stdout + r.stderr, self.log.read_text(), dest

    def test_the_snapshot_is_a_fifth_of_the_volume_within_the_room_of_its_group(self):
        for size, free, want, said in ((50 << 30, 25600, 2560, '10GiB'),        # 50 GiB: 10 GiB of 4 MiB extents
                                       (2 << 30, 25600, 256, '1.0GiB'),         # 2 GiB: the 1 GiB floor
                                       (50 << 30, 1000, 1000, '4.0GiB')):       # only 3.9 GiB free: all of it
            with self.subTest(size=size, free=free):
                self.log.write_text('')
                self.lvm(size, free_extents=free)
                out, calls, dest = self.run_step(fix_boot='0')
                self.assertIn(f'lvcreate -s -l {want} -n root-sf-img-20261203-120000 -- /dev/vg0/root', calls)
                self.assertIn('qemu-img convert -f raw -O qcow2 -- /dev/vg0/root-sf-img-20261203-120000', calls)
                self.assertIn('lvremove -f -- /dev/vg0/root-sf-img-20261203-120000', calls)
                self.assertIn(f'info: snapshot of {said} for vg0/root', out)
                self.assertTrue(dest.exists())
                dest.unlink()
        # too little room: refused before anything is made, and the report says so first
        self.lvm(50 << 30, free_extents=100)
        for apply in (False, True):
            self.log.write_text('')
            out, calls, dest = self.run_step(fix_boot='0', apply=apply)
            self.assertIn('conflict: volume group vg0 has 400MiB free: a snapshot of root needs at least 1 GiB', out)
            self.assertEqual(calls, '')
            self.assertFalse(dest.exists())

    def test_a_thin_volume_gets_a_thin_snapshot(self):
        self.lvm(50 << 30, pool='pool0')
        out, calls, _ = self.run_step(fix_boot='0')
        self.assertIn('lvcreate -s -kn -n root-sf-img-20261203-120000 -- /dev/vg0/root', calls)
        self.assertNotIn(' -l ', calls)
        self.assertIn('info: a thin snapshot of vg0/root, in its pool pool0', out)

    def test_no_virt_customize_is_missing_and_nothing_is_copied(self):
        out, calls, dest = self.run_step(src='/dev/sdb')
        self.assertIn('missing: virt-customize (guestfs-tools', out)
        self.assertNotIn('ok: wrote', out)
        self.assertEqual(calls, '')
        out, calls, dest = self.run_step(src='/dev/sdb', fix_boot='0')
        self.assertIn(f'ok: wrote {dest} (qcow2)', out)

    def test_a_failed_fix_up_is_a_conflict_not_ok(self):
        self.stub('virt-customize', 'echo "virt-customize: error: no operating systems were found in the guest image" >&2; exit 1')
        out, _, dest = self.run_step(src='/dev/sdb')
        self.assertTrue(dest.exists(), 'the image was written')
        self.assertIn(f'conflict: wrote {dest}, but virt-customize could not fix it up to boot (exit 1): virt-customize: error: no operating systems', out)
        self.assertNotIn('ok: wrote', out)
        dest.unlink()
        self.guest_tools()          # an image with no initramfs tool at all
        out, _, _ = self.run_step(src='/dev/sdc')
        self.assertIn('the image has no dracut, update-initramfs or mkinitcpio', out)
        self.assertNotIn('ok: wrote', out)

    def test_each_initramfs_tool_builds_for_every_kernel_with_virtio(self):
        self.guest_tools('dracut')
        out, calls, dest = self.run_step(src='/dev/sdb')
        self.assertIn('dracut --regenerate-all -f --no-hostonly --add-drivers virtio_blk virtio_scsi virtio_pci', calls)
        self.assertIn('info: virtio drivers added to the initramfs of every kernel in the image', out)
        self.assertIn(f'ok: wrote {dest}', out)
        for tool in ('mkinitcpio', 'update-initramfs'):
            shutil.rmtree(self.d / 'gbin')
            dest.unlink()
            self.log.write_text('')
            self.guest_tools(tool)
            if tool == 'update-initramfs':
                (self.guest / 'etc' / 'initramfs-tools').mkdir()
                (self.guest / 'etc' / 'initramfs-tools' / 'modules').write_text('virtio_blk\n')
            out, calls, dest = self.run_step(src='/dev/sdb')
            self.assertIn(f'ok: wrote {dest}', out)
            if tool == 'mkinitcpio':
                self.assertIn('mkinitcpio -P', calls)
                self.assertEqual((self.guest / 'etc' / 'mkinitcpio.conf.d' / 'sf-virtio.conf').read_text(), 'MODULES=(virtio_blk virtio_scsi virtio_pci)\n')
            else:
                self.assertIn('update-initramfs -u -k all', calls)
                self.assertEqual((self.guest / 'etc' / 'initramfs-tools' / 'modules').read_text(), 'virtio_blk\nvirtio_scsi\nvirtio_pci\n')

    def test_fstab_entries_that_name_a_device_become_uuids_the_image_holds(self):
        host_fstab = self.d / 'host-fstab'
        lines = '/dev/sda1 / ext4 defaults 0 1\n/dev/sdb1 /data ext4 nofail 0 2\nUUID=bbbb /boot ext4 defaults 0 2\n'
        host_fstab.write_text(lines)
        (self.guest / 'etc' / 'fstab').write_text(lines)
        self.stub('blkid', 'case ${@: -1} in /dev/sda1) echo 1111-aaaa ;; /dev/sdb1) echo 2222-bbbb ;; *) exit 2 ;; esac')
        script = DISK_HARNESS + 'APPLY=1\n' + self.steps_clone.PHASE7_BASH + f'\nsf_image_fix {host_fstab}\n'
        fix = subprocess.run([str(self.bin / 'bash'), '-c', script], capture_output=True, text=True, timeout=30, env={'PATH': str(self.bin)}).stdout
        self.assertTrue(fix.startswith("pairs='/dev/sda1=1111-aaaa /dev/sdb1=2222-bbbb'\n"), fix)
        self.guest_tools('dracut')              # the image holds 1111-aaaa (its root), not the data disk's 2222-bbbb
        r = subprocess.run([str(self.bin / 'virt-customize'), '-a', 'img', '--run-command', fix], capture_output=True, text=True, timeout=30, env={'PATH': str(self.bin)})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.guest / 'etc' / 'fstab').read_text(), 'UUID=1111-aaaa / ext4 defaults 0 1\n/dev/sdb1 /data ext4 nofail 0 2\nUUID=bbbb /boot ext4 defaults 0 2\n')
        self.assertEqual(r.stdout.splitlines()[:2], ['sf-fstab: /dev/sda1 UUID=1111-aaaa', 'sf-fstab-left: /dev/sdb1'])
        # in the step, each line is said: the one done, and the one left to do by hand
        self.stub('virt-customize', 'printf "%s\\n" "sf-fstab: /dev/sda1 UUID=1111-aaaa" "sf-fstab-left: /dev/sdb1"')
        out, _, _ = self.run_step(src='/dev/sdb')
        self.assertIn('info: fstab of the image: /dev/sda1 UUID=1111-aaaa in place of the device name', out)
        self.assertIn('missing: fstab of the image still names /dev/sdb1, which is not there under virtio', out)

    def test_the_step_and_its_playbook_task_pass_bash_and_shellcheck(self):
        task = {'type': 'disk-image', 'host': 'nas', 'params': {'source_dev': '/dev/vg0/root', 'dest': '/srv/vm/nas.qcow2', 'format': 'qcow2', 'fix_boot': True}}
        f = self.d / 'step.sh'
        f.write_text('#!/usr/bin/env bash\n' + DISK_HARNESS + 'APPLY=0\n' + self.steps_clone.PHASE7_BASH + '\nt_disk_image /dev/vg0/root /srv/vm/nas.qcow2 qcow2 1\n')
        self.assertEqual(subprocess.run(['bash', '-n', str(f)], capture_output=True, text=True).stderr, '')
        if SHELLCHECK:
            r = subprocess.run([SHELLCHECK, '-S', 'warning', '-s', 'bash', str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
        cmd = self.steps_clone._ansible_phase7('t_disk_image', ('source_dev', 'dest', 'format', 'fix_boot'))(task)['ansible.builtin.shell']['cmd']
        f.write_text(cmd)
        self.assertEqual(subprocess.run(['bash', '-n', str(f)], capture_output=True, text=True).stderr, '')

if __name__ == '__main__':
    unittest.main()
