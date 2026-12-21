"""Workers on the exits (the SF Edge design, "Workers on the exits"; compile_workers.py, edgeworkers.py, exitworkers.py): a worker's
definition and its limits; its plans, with the code diff, as admin; what an exit's bundle carries and how the exit checks it
(every module and the version by SHA-256); the order of the checks in nginx (firewall, access rules, WAF, sign-in, then the worker)
and fail open or closed; workerd's configuration (no way out but the hosts named, nothing of the exit's); the generation the worker
container runs and its SHA256SUMS; the Durable Objects' home, its move when it goes down, and the snapshots only the home sends;
the worker's log lines; the container's isolation as the compose files have it; and no product name in what a person sees.

Not here: workerd itself running a worker behind nginx, which the heavy block's test_edge_worker_image does in Docker."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import base64
import hashlib
import io
import json
import os
import re
import sqlite3
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from storageforge_edge import compile_nginx as cn
from storageforge_edge import compile_workers as cw
from storageforge_edge import composefiles, edgeworkers, edgevisitors, exithealth, exitworkers, logship, plans
from storageforge_edge import exit as ex

from test_edge_sites import ALL, SiteCase

ROOT = Path(__file__).resolve().parent.parent
T0 = 1_900_000_000
HELLO = 'export default { async fetch(req, env) { return new Response("hello " + env.GREETING); } };\n'


def definition(code=HELLO, **kw):
    return {'main': 'index.js', 'compatibility_date': '2026-11-01',
            'modules': [{'name': 'index.js', 'type': 'esm', 'content': code}], **kw}


class Definition(unittest.TestCase):
    def bad(self, why, **kw):
        with self.assertRaisesRegex(cw.WorkerError, why):
            cw.check_definition({**definition(), **kw})

    def test_a_good_one_is_kept_in_its_one_shape(self):
        d = cw.check_definition(definition(vars={'GREETING': 'hi'}, outbound=['API.example.net', 'api.example.net:443', 'x.example.org:8443']))
        self.assertEqual(d['outbound'], ['api.example.net', 'x.example.org:8443'])
        self.assertEqual(cw.outbound_of(d), [('api.example.net', 443), ('x.example.org', 8443)])
        self.assertEqual(cw.version_sha256(d), cw.version_sha256(cw.check_definition(d)), 'checking it again changes nothing')
        self.assertNotEqual(cw.version_sha256(d), cw.version_sha256({**d, 'vars': {'GREETING': 'ho'}}), 'a var is part of the version')

    def test_size_and_module_limits(self):
        big = 'x' * (cw.MAX_WORKER_BYTES // 2 + 1)
        self.bad('at most 1024 KiB', modules=[{'name': 'index.js', 'type': 'esm', 'content': HELLO},
                                              {'name': 'a.txt', 'type': 'text', 'content': big}, {'name': 'b.txt', 'type': 'text', 'content': big}])
        self.bad('1 to 32 modules', modules=[])
        self.bad('1 to 32 modules', modules=[{'name': f'm{i}.js', 'type': 'esm', 'content': ''} for i in range(33)])
        self.bad('not a module name', modules=[{'name': 'sfe-entry.js', 'type': 'esm', 'content': HELLO}], main='sfe-entry.js')
        self.bad('not a module name', modules=[{'name': '../x.js', 'type': 'esm', 'content': HELLO}], main='../x.js')
        self.bad('two modules', modules=[{'name': 'index.js', 'type': 'esm', 'content': HELLO}] * 2)
        self.bad('the type is one of', modules=[{'name': 'index.js', 'type': 'commonjs', 'content': HELLO}])
        self.bad('exactly name, type and content', modules=[{'name': 'index.js', 'type': 'esm', 'content': HELLO, 'path': '/etc'}])
        self.bad('not a WebAssembly module', modules=[{'name': 'index.js', 'type': 'esm', 'content': HELLO},
                                                     {'name': 'a.wasm', 'type': 'wasm', 'content': base64.b64encode(b'ELF').decode()}])
        self.bad('not JSON', modules=[{'name': 'index.js', 'type': 'esm', 'content': HELLO}, {'name': 'a.json', 'type': 'json', 'content': '{'}])
        self.bad('main names one of its esm', main='other.js')
        self.bad('has no', bindings=[])
        self.bad('compatibility date', compatibility_date='2020-01-01')
        ok = cw.check_definition(definition(modules=[{'name': 'index.js', 'type': 'esm', 'content': HELLO},
                                                     {'name': 'a.wasm', 'type': 'wasm', 'content': base64.b64encode(b'\0asm\1\0\0\0').decode()}]))
        self.assertEqual(cw.decoded(ok['modules'][1])[:4], b'\0asm')

    def test_outbound_hosts_are_internet_names_never_addresses_or_internal_names(self):
        for bad in ('10.0.0.1', '[::1]', 'localhost', 'nas.local', 'db.internal', 'x.' + cn.PRIVATE_SUFFIX, 'a b.example', 'x.example:0'):
            with self.subTest(bad):
                self.bad('host name|internal name|port', outbound=[bad])
        self.bad('at most 16 outbound', outbound=[f'h{i}.example.net' for i in range(17)])

    def test_vars_and_durable_objects_do_not_take_our_names(self):
        self.bad('not a var name', vars={'ORIGIN': 'x'})
        self.bad('not a var name', vars={'__SFE_DO_HOME': 'x'})
        self.bad('at most 4096 bytes', vars={'BIG': 'x' * 4097})
        self.bad('not a binding name', durable_objects=[{'binding': 'ORIGIN', 'class': 'C'}])
        self.bad('a binding or a class twice', durable_objects=[{'binding': 'A', 'class': 'C'}, {'binding': 'B', 'class': 'C'}])

    def test_attachment_limits(self):
        self.assertEqual(cw.check_attachment({}), {'fail': 'closed', 'timeout_ms': 5000, 'memory_mb': 128}, 'fail closed by default')
        for bad in ({'fail': 'maybe'}, {'timeout_ms': 50}, {'timeout_ms': 60000}, {'memory_mb': 8}, {'memory_mb': 4096}, {'timeout_ms': True}):
            with self.subTest(bad), self.assertRaises(cw.WorkerError):
                cw.check_attachment(bad)


class Config(unittest.TestCase):
    """What the exit writes for workerd and what nginx serves, from the sample set the image's selftest checks with nginx -t."""

    def setUp(self):
        self.files = ex.sample_set(T0)
        self.atts = {a['resource']: a for a in exitworkers.parse(self.files)}

    def test_workerd_reaches_nothing_but_the_exit(self):
        web, app = self.atts['web'], self.atts['app']
        conf = cw.capnp(web, '10.255.255.251', '10.255.255.250')
        self.assertIn('globalOutbound = "outbound"', conf, 'web has an outbound host: its router')
        self.assertIn('(name = "none", network = (allow = []))', conf)
        self.assertIn('external = (address = "10.255.255.250:21100"', conf, 'its ORIGIN is the exit, on its workers address')
        self.assertIn('external = (address = "10.255.255.250:21700"', conf, 'its outbound host: through the exit, which makes the TLS')
        for a in self.atts.values():
            text = cw.capnp(a, '10.255.255.251', '10.255.255.250')
            addrs = set(re.findall(r'address = "([0-9.]+):', text))
            self.assertLessEqual(addrs, {'10.255.255.251', '10.255.255.250', '127.0.0.1'}, 'no other address at all')
            self.assertNotRegex(text, r'network = \(allow = \["public"', 'never the internet itself')
            self.assertIn('--max-old-space-size=', text)
        plain = cw.check_definition(definition())
        att = cw.attachment('plain', 2, 'plain', 1, plain, 'closed', 5000, 64, None, egress_first=0)
        self.assertIn('globalOutbound = "none"', cw.capnp(att, '10.255.255.251', '10.255.255.250'), 'no outbound host: no way out')
        self.assertIn('durableObjectStorage = (localDisk = "do-disk")', cw.capnp(web, '10.255.255.251', '10.255.255.250'))
        self.assertIn('/data/do/web/1', cw.capnp(web, '10.255.255.251', '10.255.255.250'), 'its epoch\'s own folder')
        self.assertIn('__SFE_DO_HOME', cw.capnp(app, '10.255.255.251', '10.255.255.250'), 'off the home: forwarded')
        self.assertNotIn('durableObjectStorage', cw.capnp(app, '10.255.255.251', '10.255.255.250'))

    def test_no_secret_of_the_exit_reaches_the_worker(self):
        made = {}
        for a in self.atts.values():
            made.update(cw.process_files(a, a['code'], '10.255.255.251', '10.255.255.250'))
        text = '\n'.join(v.decode('utf-8', 'replace') for v in made.values())
        for secret in ('PRIVATE KEY', 'PresharedKey', 'token', 'crowdsec', 'authelia', 'jwt', 'session'):
            self.assertNotIn(secret.lower(), text.lower(), secret)
        self.assertNotIn('$sfe_name', self.files['http/web.conf'] + self.files['http/app.conf'])

    def test_the_worker_comes_after_the_firewall_the_rules_the_waf_and_the_sign_in(self):
        conf = self.files['http/web.conf']
        loc = conf[conf.index('    location / {'):conf.index('    location @sfe_worker_failed')]
        order = [loc.index(x) for x in ('error_page 502 504 = @sfe_worker_failed', 'if ($sfe_web_verdict = deny) { return 403; }',
                                        'auth_request /.sfe-auth;', 'modsecurity on;', 'limit_req zone=sfe_web', 'proxy_pass http://@WORKER@:20100;')]
        self.assertEqual(order, sorted(order))
        self.assertEqual(loc.count('proxy_pass'), 1, 'the worker, and nothing else, answers here')
        self.assertNotIn('proxy_intercept_errors', conf, 'the worker\'s own error pages pass through')
        for name in ('web', 'app'):
            self.assertIn('modsecurity on;', self.files[f'http/{name}.conf'])
        fw = cn.nft_ruleset({**json.loads(self.files['firewall.json']), 'gate': None, 'controller': [('10.99.0.1', 8443)]})
        self.assertIn('ip saddr 10.255.255.251 ip daddr 10.255.255.250 tcp dport 21100-22099 counter accept', fw)

    def test_fail_open_passes_to_the_targets_and_fail_closed_answers_503(self):
        web = self.files['http/web.conf']
        failed = web[web.index('    location @sfe_worker_failed'):]
        self.assertIn('proxy_pass http://sfe_web;', failed, 'web fails open: its targets')
        self.assertIn('modsecurity on;', failed, 'still behind the WAF')
        self.assertNotIn('limit_req', failed[:failed.index('}')], 'its rate limit was passed once')
        app = self.files['http/app.conf']
        self.assertRegex(app, r'location @sfe_worker_failed \{\n\s+return 503;\n\s+\}', 'app fails closed')
        entry = cw.entry_js(self.atts['app'])
        self.assertIn(cw.FAILED_LOCATION, entry)
        self.assertIn("startsWith('x-accel-')", entry, 'the worker cannot send nginx elsewhere itself')
        self.assertIn('const LIMIT_MS = 5000;', entry)

    def test_the_worker_is_told_the_user_and_groups_only(self):
        _, lines = cw.location_lines(self.atts['app'], 'on')
        text = '\n'.join(lines)
        self.assertIn('proxy_set_header Remote-User $sfe_user;', text)
        self.assertIn('proxy_set_header Remote-Groups $sfe_groups;', text)
        self.assertIn('proxy_set_header Remote-Email "";', text)
        self.assertIn('proxy_set_header Remote-Name "";', text)
        _, off = cw.location_lines(self.atts['web'], 'off')
        self.assertNotIn('$sfe_user', '\n'.join(off), 'a resource that forwards no identity: none to the worker')
        origin = self.files['http/_workers.conf']
        self.assertIn('proxy_set_header Remote-Email "";', origin)
        self.assertIn('if ($sfe__worker = 0) { return 444; }', origin, 'only the worker container may use these listeners')

    def test_outbound_tls_is_made_by_nginx_with_hybrid_groups_first_and_the_chain_checked(self):
        conf = self.files['http/_workers.conf']
        self.assertIn('proxy_ssl_verify on;', conf)
        self.assertIn('proxy_ssl_conf_command Groups X25519MLKEM768:SecP384r1MLKEM1024', conf)


class ExitCheck(unittest.TestCase):
    def test_every_module_and_the_version_are_checked_against_their_sha256(self):
        files = ex.sample_set(T0)
        self.assertEqual(len(exitworkers.parse(files)), 2)
        bad = {**files, 'workers/hello/1/index.js': files['workers/hello/1/index.js'] + '// changed\n'}
        with self.assertRaisesRegex(exitworkers.ExitWorkerError, 'does not match its SHA-256'):
            exitworkers.parse(bad)
        doc = json.loads(files['workers.json'])
        doc['attachments'][0]['vars'] = {'GREETING': 'changed'}
        with self.assertRaisesRegex(exitworkers.ExitWorkerError, 'version 1 does not match its SHA-256'):
            exitworkers.parse({**files, 'workers.json': json.dumps(doc)})
        doc = json.loads(files['workers.json'])
        doc['attachments'][1]['index'] = 0
        with self.assertRaisesRegex(exitworkers.ExitWorkerError, 'a number of its own'):
            exitworkers.parse({**files, 'workers.json': json.dumps(doc)})
        missing = {k: v for k, v in files.items() if k != 'workers/hello/1/data.json'}
        with self.assertRaisesRegex(exitworkers.ExitWorkerError, 'not in the set'):
            exitworkers.parse(missing)

    def test_the_generation_is_written_with_its_sums_and_current_last(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {'STORAGEFORGE_EDGE_WORKER_CONF': f'{d}/conf',
                                                                             'STORAGEFORGE_EDGE_WORKER_DATA': f'{d}/data'}):
            Path(d, 'data').mkdir()
            said = exitworkers.sync(ex.sample_set(T0))
            self.assertIn('workers: 2 running', said)
            conf = Path(d, 'conf')
            gen = (conf / 'current').read_text().strip()
            self.assertRegex(gen, r'^g-[0-9a-f]{16}$')
            sums = (conf / gen / 'SHA256SUMS').read_text().splitlines()
            listed = {line.split('  ', 1)[1] for line in sums}
            there = {'./' + str(p.relative_to(conf / gen)) for p in (conf / gen).rglob('*') if p.is_file() and p.name != 'SHA256SUMS'}
            self.assertEqual(listed, there)
            for line in sums:
                digest, rel = line.split('  ', 1)
                self.assertEqual(hashlib.sha256((conf / gen / rel).read_bytes()).hexdigest(), digest)
            self.assertTrue((conf / gen / 'web' / 'config.capnp').is_file())
            self.assertTrue((Path(d, 'data') / 'do' / 'web' / '1').is_dir(), 'the home\'s Durable Objects folder, its epoch')
            self.assertFalse((Path(d, 'data') / 'do' / 'app').exists(), 'not the home of app\'s')
            self.assertEqual(exitworkers.sync(ex.sample_set(T0)).count('new'), 0, 'the same set: the same generation')


class Snapshots(unittest.TestCase):
    def test_a_snapshot_holds_the_sqlite_files_and_a_restore_takes_only_those(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, 'src', 'ns1')
            src.mkdir(parents=True)
            db = sqlite3.connect(src / 'abc.sqlite')
            db.execute('CREATE TABLE t (v)')
            db.execute("INSERT INTO t VALUES ('kept')")
            db.commit()
            db.close()
            out = Path(d, 'snap.tgz')
            exitworkers.snapshot_files(Path(d, 'src'), out)
            dest = Path(d, 'dest')
            exitworkers.restore_files(out, dest)
            got = sqlite3.connect(dest / 'ns1' / 'abc.sqlite').execute('SELECT v FROM t').fetchall()
            self.assertEqual(got, [('kept',)])
            with self.assertRaisesRegex(ValueError, 'is there already'):
                exitworkers.restore_files(out, dest)
            evil = Path(d, 'evil.tgz')
            with tarfile.open(evil, 'w:gz') as t:
                info = tarfile.TarInfo('../../etc/x.sqlite')
                info.size = 1
                t.addfile(info, io.BytesIO(b'x'))
            with self.assertRaisesRegex(ValueError, 'not a Durable Object file'):
                exitworkers.restore_files(evil, Path(d, 'dest2'))


class Plans(SiteCase):
    def setUp(self):
        super().setUp()
        self.add_site()
        self.plan('target-add', resource='files', site='home', address='192.168.1.10', port=443)
        self.plan('resource-exit', name='files', exits=['exit1', 'exit2'])

    def bundle_files(self, node):
        m = self.files_of(node)
        return {f['path'].removeprefix('exit/'): f['content'] for f in m['files']}

    def test_a_worker_is_made_with_its_code_diff_and_runs_on_every_exit_of_its_resource(self):
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, 'worker-set', {'name': 'hello', 'definition': definition(vars={'GREETING': 'hi'})},
                           'authelia:alice', ALL)
        after = p['changes'][0]['after']
        self.assertEqual(after['version'], 1)
        self.assertIn('+export default { async fetch(req, env) { return new Response("hello " + env.GREETING); } };', after['code diff'])
        self.assertEqual(plans.PERMISSION['worker-set'], 'settings', 'admin only')
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'may not'):
            plans.make(self.e.ctl, conn, 'worker-set', {'name': 'x', 'definition': definition()}, 'authelia:bob', frozenset({'view', 'change'}))
        with self.e.ctl.connect() as conn:
            plans.apply(self.e.ctl, conn, p['id'], 'authelia:alice', ALL, reconfirm='authelia-totp')
        self.refused('worker-set', 'changes nothing', name='hello', definition=definition(vars={'GREETING': 'hi'}))
        v2 = self.plan('worker-set', name='hello', definition=definition(HELLO.replace('hello ', 'hi '), vars={'GREETING': 'hi'}))
        diff = v2['plan']['changes'][0]['after']['code diff']
        self.assertTrue(any(x.startswith('-') and 'hello ' in x for x in diff) and any(x.startswith('+') and 'hi ' in x for x in diff), diff)
        audit = [a for a in self.e.audit() if a[1] == 'worker-set']
        self.assertEqual(len(audit), 2)
        with self.e.ctl.connect() as conn:
            dump = json.dumps([list(r) for r in conn.execute('SELECT * FROM edge_audit').fetchall()], default=str)
        self.assertNotIn('return new Response', dump, 'the audit keeps the SHA-256, never the code')
        done = self.plan('worker-attach', resource='files', worker='hello')
        self.assertTrue(done['published'], 'the exits get it in their next bundle')
        for node in ('exit1', 'exit2'):
            files = self.bundle_files(node)
            doc = json.loads(files['workers.json'])
            a = doc['attachments'][0]
            self.assertEqual((a['resource'], a['worker'], a['version'], a['fail']), ('files', 'hello', 2, 'closed'))
            self.assertEqual(files['workers/hello/2/index.js'], HELLO.replace('hello ', 'hi '))
            self.assertEqual(len(exitworkers.parse(files)), 1, f'{node} takes its own bundle')
            self.assertIn('proxy_pass http://@WORKER@:20100;', files['http/files.conf'])

    def test_attach_detach_and_remove(self):
        self.plan('worker-set', name='hello', definition=definition())
        self.refused('worker-attach', 'no worker', resource='files', worker='nope')
        self.refused('worker-attach', 'fail', resource='files', worker='hello', fail='sideways')
        self.plan('worker-attach', resource='files', worker='hello', fail='open', timeout_ms=2000)
        self.refused('worker-attach', 'changes nothing', resource='files', worker='hello', fail='open', timeout_ms=2000)
        self.refused('worker-remove', 'detach it first', name='hello')
        self.plan('worker-detach', resource='files')
        self.assertNotIn('workers.json', self.bundle_files('exit1'))
        self.plan('worker-remove', name='hello')
        with self.e.ctl.connect() as conn:
            self.assertEqual(edgeworkers.names(conn), [])
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM edge_worker_versions').fetchone()[0], 0)

    def test_a_tcp_resource_takes_no_worker(self):
        self.plan('worker-set', name='hello', definition=definition())
        self.plan('resource-add', name='ssh', domain='ssh.example.org', protocol='tcp', port=2222)
        self.refused('worker-attach', 'HTTP', resource='ssh', worker='hello')

    def test_durable_objects_have_one_home_that_moves_when_it_goes_down_and_only_it_sends_snapshots(self):
        d = definition('export class C { async fetch() { return new Response("1"); } }\n' + HELLO,
                       durable_objects=[{'binding': 'C', 'class': 'C'}])
        self.plan('worker-set', name='counter', definition=d)
        self.plan('worker-attach', resource='files', worker='counter')
        with self.e.ctl.connect() as conn:
            a = edgeworkers.attachment(conn, 'files')
        self.assertEqual((a['home'], a['epoch']), ('exit1', 1))
        data = b'snapshot bytes'
        part = {'resource': 'files', 'epoch': 1, 'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data), 'index': 0, 'count': 1,
                'data': base64.b64encode(data).decode()}
        with self.e.ctl.connect() as conn:
            with self.assertRaisesRegex(edgeworkers.WorkerPlanError, 'not the home'):
                edgeworkers.take_state(self.e.ctl, conn, 'exit2', part)
            with self.assertRaisesRegex(edgeworkers.WorkerPlanError, 'not the home'):
                edgeworkers.take_state(self.e.ctl, conn, 'exit1', {**part, 'epoch': 0})
            self.assertEqual(edgeworkers.take_state(self.e.ctl, conn, 'exit1', part), {'ok': True, 'complete': True})
            conn.commit()
        e1 = json.loads(self.bundle_files('exit1')['workers.json'])['attachments'][0]['do']
        e2 = json.loads(self.bundle_files('exit2')['workers.json'])['attachments'][0]['do']
        self.assertTrue(e1['home'])
        self.assertFalse(e2['home'])
        with self.e.ctl.connect() as conn, mock.patch.object(exithealth, 'states', return_value={('exit1', 'files'): {'state': 'down'}}):
            moved = edgeworkers.follow_homes(self.e.ctl, conn, T0)
            conn.commit()
        self.assertEqual([(m['before'], m['after'], m['epoch']) for m in moved], [('exit1', 'exit2', 2)])
        self.assertEqual(moved[0]['restores']['from'], 'exit1')
        self.assertIn(('system', 'worker-home', 'ok'), self.e.audit())
        with self.e.ctl.connect() as conn:
            self.e.ctl.publish(conn, 'test')
            with self.assertRaisesRegex(edgeworkers.WorkerPlanError, 'not the home'):
                edgeworkers.take_state(self.e.ctl, conn, 'exit1', part)
            got = edgeworkers.give_state(conn, 'exit2', {'resource': 'files', 'sha256': part['sha256'], 'index': 0})
            self.assertEqual(base64.b64decode(got['data']), data)
            with self.assertRaisesRegex(edgeworkers.WorkerPlanError, 'not the home'):
                edgeworkers.give_state(conn, 'exit1', {'resource': 'files', 'sha256': part['sha256'], 'index': 0})
        new = json.loads(self.bundle_files('exit2')['workers.json'])['attachments'][0]['do']
        self.assertTrue(new['home'])
        self.assertEqual((new['epoch'], new['restore']['sha256']), (2, part['sha256']), 'the new home restores the snapshot first')

    def test_log_lines_are_kept_per_resource_without_a_client_or_a_body(self):
        self.plan('worker-set', name='hello', definition=definition())
        self.plan('worker-attach', resource='files', worker='hello')
        row = logship.clean('worker', {'time': 'x', 'at': T0, 'resource': 'files', 'level': 'error', 'msg': 'boom\x00' + 'y' * 5000})
        self.assertEqual(set(row), {'time', 'at', 'resource', 'level', 'msg'})
        self.assertLessEqual(len(row['msg']), 2048)
        edgevisitors.check_batch({'seq': 1, 'lines': {'worker': [row]}})
        with self.e.ctl.connect() as conn:
            n = edgeworkers.take_logs(conn, 'exit1', [row, {**row, 'resource': 'unknown'}], T0)
            conn.commit()
            self.assertEqual(n, 1, 'a resource with no worker: dropped')
            self.assertEqual(edgeworkers.logs(conn, 'files')[0]['level'], 'error')


    def test_the_crypto_inventory_records_the_outbound_fallback_as_an_exception(self):
        from storageforge_edge import inventory
        self.plan('worker-set', name='hello', definition=definition(outbound=['api.example.net']))
        self.plan('worker-attach', resource='files', worker='hello')
        with self.e.ctl.connect() as conn:
            rows = {r['id']: r for r in inventory.inventory(self.e.ctl, conn)['rows']}
        out = rows['exit-worker-outbound']
        self.assertEqual(out['status'], 'classical-exception')
        for part in ('2026-12-12', 'owner', 'Why', 'Until', 'api.example.net', 'X25519MLKEM768'):
            self.assertIn(part, out['detail'])
        self.assertEqual(rows['exit-worker-code']['status'], 'hybrid')


class Isolation(unittest.TestCase):
    def test_the_worker_container_has_no_capability_no_port_no_way_out(self):
        for text in ((ROOT / 'docker' / 'edge-exit' / 'compose.yml').read_text(),
                     composefiles.exit_compose('', 'registry.example.net/storageforge-edgeexit:1', 53311)):
            doc = yaml.safe_load(text)
            w = doc['services']['worker']
            self.assertTrue(w['read_only'])
            self.assertEqual(w['cap_drop'], ['ALL'])
            self.assertNotIn('cap_add', w)
            self.assertIn('no-new-privileges:true', w['security_opt'])
            self.assertEqual(w['user'], '10007:10007')
            self.assertNotIn('ports', w)
            self.assertNotIn('environment', w, 'nothing of the exit\'s, no secret')
            self.assertNotIn('secrets', w)
            self.assertEqual(set(w['networks']), {'workers'})
            self.assertTrue(doc['networks']['workers']['internal'])
            self.assertTrue(any(v.endswith('worker-conf:/conf:ro') for v in w['volumes']), 'the configuration, read only')
            lim = w['deploy']['resources']['limits']
            self.assertTrue(lim['memory'] and lim['cpus'] and lim['pids'])
            e = doc['services']['exit']
            self.assertEqual(e['networks']['workers']['ipv4_address'], composefiles.WORKER_EXIT_ADDR)
            self.assertEqual(w['networks']['workers']['ipv4_address'], composefiles.WORKER_ADDR)
            self.assertEqual((cw.DEFAULT_WORKER_ADDR, cw.DEFAULT_EXIT_ADDR), (composefiles.WORKER_ADDR, composefiles.WORKER_EXIT_ADDR))

    def test_the_image_pins_workerd_and_runs_as_its_own_uid(self):
        text = (ROOT / 'Dockerfile').read_text()
        stage = text[text.index('AS edgeworker-bin'):text.index('# ── runtime')]
        self.assertRegex(stage, r'ADD --checksum=sha256:[0-9a-f]{64} \\\n\s+https://github.com/cloudflare/workerd/releases/download/\$\{WORKERD_VERSION\}/')
        self.assertIn('ARG WORKERD_VERSION=v1.', stage)
        self.assertIn('USER 10007:10007', stage)
        self.assertNotRegex(stage, r'curl[^\n]*\|\s*(ba)?sh')
        run = (ROOT / 'docker' / 'edge-worker' / 'run.sh').read_text()
        self.assertIn('sha256sum -c', run)
        self.assertIn('HEALTH_FAILS=3', run)


class WhiteLabel(unittest.TestCase):
    def test_no_product_name_in_what_a_person_sees_of_workers(self):
        static = ROOT / 'storageforge_edge' / 'static'
        html = (static / 'edge.html').read_text()
        part = html[html.index('id="tab-workers"'):]
        part = part[:part.index('</section>')]
        js = (static / 'edge.js').read_text()
        jspart = js[js.index('// ── workers'):]
        jspart = jspart[:jspart.index('// ── end of workers')]
        for text in (part, jspart):
            visible = ' '.join(re.findall(r"'([^'\n]*)'|\"([^\"\n]*)\"|>([^<]+)<", text) and
                               [x for t in re.findall(r"'([^'\n]*)'|\"([^\"\n]*)\"|>([^<]+)<", text) for x in t if x])
            for word in ('StorageForge', 'SF Edge', 'SFProxy', 'Cloudflare', 'workerd'):
                self.assertNotRegex(visible.lower(), r'\b' + re.escape(word.lower()) + r'\b', word)
        with tempfile.TemporaryDirectory():
            for a in exitworkers.parse(ex.sample_set(T0)):
                page = cn.error_pages('')
                self.assertNotIn('workerd', json.dumps(page).lower())
                self.assertNotIn('cloudflare', cw.entry_js(a).lower())


if __name__ == '__main__':
    unittest.main()
