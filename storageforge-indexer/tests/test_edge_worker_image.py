"""The edge functions' image behind the exit's image, run by the real Docker, on networks and volumes made for the test and removed
after it (heavy block):

    WorkerBehindNginx   the exit's nginx (the set the controller would send, rendered and served as the exit does, without its
                        firewall, which needs NET_ADMIN and is tested in test_edge_exit) passes a resource's requests to a hello-world
                        worker in the worker image, which runs as the compose file runs it (uid 10007, read-only, no capability, on an
                        internal network with the exit only). The worker answers and reaches the target through env.ORIGIN; a
                        request the WAF blocks never reaches it (its log lines say so); it fails closed (503) or open (the target)
                        when it throws or is too slow; its fetch() to anything not named is refused; an X-Accel-Redirect of its own
                        does nothing; and from its container the target is not reachable at all.

The images are the caller's, built before:

    docker build --target edgeworker -t edgeworker-test:1 .
    docker build --target edgeexit -t edgeexit-test:1 .
    STORAGEFORGE_TEST_EDGEEXIT_IMAGE=edgeexit-test:1 STORAGEFORGE_TEST_EDGEWORKER_IMAGE=edgeworker-test:1 \\
        python -m unittest test_edge_worker_image

Not here: Durable Objects across two exits, a snapshot sent to a controller, an outbound host over the internet (the networks are
internal), and the exit's firewall with the worker (its rule is checked as text in test_edge_workers).
"""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import json
import os
import secrets
import shutil
import time
import unittest

from storageforge_edge import compile_nginx as cn
from storageforge_edge import compile_workers as cw
from storageforge_edge import exit as ex

from test_edge_exit_image import IMAGE, PY, TARGET, DockerCase, docker

WORKER_IMAGE = os.environ.get('STORAGEFORGE_TEST_EDGEWORKER_IMAGE')

HELLO = r'''
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    console.log('seen ' + url.pathname + url.search);
    if (url.pathname === '/boom') throw new Error('boom on purpose');
    if (url.pathname === '/slow') { await new Promise((r) => setTimeout(r, 4000)); return new Response('late'); }
    if (url.pathname === '/out') {
      try { await fetch('https://example.com/'); return new Response('reached the internet'); }
      catch (err) { return new Response('refused: ' + err.message); }
    }
    if (url.pathname.startsWith('/origin/')) {
      const answer = await env.ORIGIN.fetch(request);
      const out = new Response(answer.body, answer);
      out.headers.set('x-worker', 'hello');
      return out;
    }
    return new Response('hello from the worker, ' + env.GREETING, { headers: { 'x-worker': 'hello', 'x-accel-redirect': '/etc/passwd' } });
  },
};
'''

# the exit as it runs a set: the workers' part checked and written for the worker container, then nginx
SERVE = r'''
import pathlib, subprocess, sys
from storageforge_edge import exit as e, exitworkers
state = pathlib.Path('/var/lib/storageforge-edge-exit')
files = e.read_set(pathlib.Path('/set'))
print(exitworkers.check(files), flush=True)
print(exitworkers.sync(files), flush=True)
e.put_live(files, state)
e.AuditSink()
sys.exit(subprocess.call(['/usr/bin/nginx', '-e', 'stderr', '-c', str(e.live_conf() / 'nginx.conf'), '-g', 'daemon off;']))
'''

# a client: (status, body, x-worker) of each request, with curl
CLIENT = r'''
import json, subprocess, sys
out = []
for host, path in json.loads(sys.argv[1]):
    p = subprocess.run(['curl', '-sk', '-D', '/tmp/h', '-o', '/tmp/b', '-w', '%{http_code}', '--max-time', '15',
                        '--resolve', f'{host}:443:{sys.argv[2]}', f'https://{host}{path}'], capture_output=True, text=True)
    try:
        body = open('/tmp/b', errors='replace').read()[:300]
        head = open('/tmp/h', errors='replace').read().lower()
    except OSError:
        body, head = '', ''
    xw = next((l.split(':', 1)[1].strip() for l in head.splitlines() if l.startswith('x-worker:')), '')
    out.append([p.stdout or '000', body, xw])
print(json.dumps(out))
'''


@unittest.skipUnless(shutil.which('docker') and IMAGE and WORKER_IMAGE,
                     'needs docker, STORAGEFORGE_TEST_EDGEEXIT_IMAGE and STORAGEFORGE_TEST_EDGEWORKER_IMAGE')
class WorkerBehindNginx(DockerCase):
    def setUp(self):
        super().setUp()
        self.wnet = f'sfe-wk-test-{self.tag}'
        for _ in range(20):
            third = secrets.randbelow(200) + 20
            self.wprefix = f'172.31.{third}'
            if docker('network', 'create', '--internal', '--subnet', f'{self.wprefix}.0/29', self.wnet, check=False).returncode == 0:
                break
        else:
            self.skipTest('no free /29 for the workers network')
        self.volumes = [f'sfe-wk-test-{self.tag}-conf', f'sfe-wk-test-{self.tag}-data']
        for v in self.volumes:
            docker('volume', 'create', v)
        self.addCleanup(self.clean_workers)

    def clean_workers(self):
        # after DockerCase.clean (cleanups run last in, first out): the containers are gone by then, so the network and volumes go
        if self.containers:
            docker('rm', '-f', '-v', *self.containers, check=False)
        docker('network', 'rm', self.wnet, check=False)
        docker('volume', 'rm', *self.volumes, check=False)

    def the_set(self, worker_ip, exit_wip):
        P = self.prefix
        hello = cw.check_definition({'main': 'index.js', 'compatibility_date': '2025-09-01', 'vars': {'GREETING': 'friend'},
                                     'modules': [{'name': 'index.js', 'type': 'esm', 'content': HELLO}]})
        target = [{'address': f'{P}.10', 'port': 8080, 'site': 'a'}]
        allow = [{'action': 'allow', 'match': {'source': ['any']}}]
        closed = {'name': 'web', 'domain': 'web.example.test', 'protocol': 'http', 'waf_mode': 'block', 'paranoia': 1, 'login': 'none',
                  'rules': allow, 'targets': target}
        opened = {**closed, 'name': 'open', 'domain': 'open.example.test'}
        closed['worker'] = cw.attachment('web', 0, 'hello', 1, hello, 'closed', 1500, 64, None, egress_first=0)
        opened['worker'] = cw.attachment('open', 1, 'hello', 1, hello, 'open', 1500, 64, None, egress_first=0)
        now = int(time.time())
        files = {'nginx.conf': cn.main_conf(), **cn.common_files(), **cn.error_pages(''),
                 'certs.json': json.dumps({'domains': [{'domain': 'web.example.test'}, {'domain': 'open.example.test'}]}),
                 'workers.json': json.dumps({'version': 1, 'attachments': [closed['worker'], opened['worker']]}),
                 'workers/hello/1/index.js': HELLO,
                 'http/_workers.conf': cw.workers_conf([closed['worker'], opened['worker']],
                                                       {r: {'scheme': 'http', 'stem': cn.var(r), 'sni': f'{r}.example.test', 'identity': False}
                                                        for r in ('web', 'open')}, {})}
        for r in (closed, opened):
            files[f'http/{r["name"]}.conf'] = cn.http_conf(r, {}, now)
            files[f'modsec/{r["name"]}.conf'] = cn.modsec_conf(r, now)
        return files

    def test_a_worker_answers_behind_the_waf_and_fails_as_it_is_told(self):
        P, W = self.prefix, self.wprefix
        exit_wip, worker_ip = f'{W}.2', f'{W}.3'
        conf, data = self.volumes
        self.run_container('t1', 10, '--read-only', '--entrypoint', PY, IMAGE, '-c', TARGET, 't1')
        folder = self.tmp / 'set' / 'exit'
        for rel, text in self.the_set(worker_ip, exit_wip).items():
            ex._write(folder / rel, text, 0o644)
        for d in [self.tmp / 'set', *[p for p in folder.rglob('*') if p.is_dir()], folder]:
            os.chmod(d, 0o755)
        exit_ = f'{self.net}-exit'
        self.containers.append(exit_)
        docker('create', '--name', exit_, '--network', self.net, '--ip', f'{P}.2', '--read-only', '--tmpfs', '/tmp',
               '--tmpfs', '/run/storageforge-edge-exit:mode=0711', '--tmpfs', '/var/lib/storageforge-edge-exit:mode=0700',
               '--tmpfs', '/etc/storageforge-edge', '--tmpfs', '/var/log/storageforge-edge-exit:mode=0755',
               '--group-add', '10007', '-v', f'{conf}:/var/lib/storageforge-edge-worker/conf', '-v', f'{data}:/var/lib/storageforge-edge-worker/data',
               '-v', f'{self.tmp / "set"}:/set:ro', '-e', 'STORAGEFORGE_EDGE_EXIT_GEOIP=off',
               '-e', f'STORAGEFORGE_EDGE_WORKER_ADDR={worker_ip}', '-e', f'STORAGEFORGE_EDGE_WORKER_EXIT_ADDR={exit_wip}',
               '--entrypoint', PY, IMAGE, '-c', SERVE)
        docker('network', 'connect', '--ip', exit_wip, self.wnet, exit_)
        docker('start', exit_)
        self.wait_for('the exit\'s nginx listening',
                      lambda: docker('exec', exit_, 'sh', '-c', 'test -s /run/storageforge-edge-exit/nginx.pid', check=False).returncode == 0
                      or docker('inspect', '-f', '{{.State.Running}}', exit_, check=False).stdout.strip() == 'false')
        if docker('inspect', '-f', '{{.State.Running}}', exit_).stdout.strip() != 'true':
            self.fail('the exit stopped: ' + docker('logs', exit_, check=False).stdout[-3000:] + docker('logs', exit_, check=False).stderr[-3000:])
        said = docker('logs', exit_).stdout
        self.assertIn('every module and version matches its SHA-256', said)
        self.assertIn('workers: 2 running', said)

        worker = f'{self.net}-worker'
        self.containers.append(worker)
        docker('run', '-d', '--name', worker, '--network', self.wnet, '--ip', worker_ip, '--read-only', '--cap-drop', 'ALL',
               '--security-opt', 'no-new-privileges:true', '--user', '10007:10007', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16m',
               '--memory', '768m', '--pids-limit', '256', '-v', f'{conf}:/conf:ro', '-v', f'{data}:/data', WORKER_IMAGE)
        self.wait_for('both workers answering their health probes',
                      lambda: {'ok web', 'ok open'} <= set(docker('exec', worker, 'cat', '/data/supervisor.status', check=False).stdout.splitlines())
                      or docker('inspect', '-f', '{{.State.Running}}', worker, check=False).stdout.strip() == 'false', seconds=90)
        if docker('inspect', '-f', '{{.State.Running}}', worker).stdout.strip() != 'true':
            self.fail('the worker container stopped: ' + docker('logs', worker, check=False).stdout[-3000:])

        W_, O_ = 'web.example.test', 'open.example.test'
        asks = [(W_, '/'), (W_, '/origin/a'), (W_, '/?q=<script>alert(1)</script>'), (W_, '/boom'), (O_, '/boom'),
                (W_, '/slow'), (O_, '/slow'), (W_, '/out')]
        name = f'{self.net}-client'
        got = docker('run', '--rm', '--name', name, '--network', self.net, '--ip', f'{P}.21', '--entrypoint', PY, IMAGE,
                     '-c', CLIENT, json.dumps(asks), f'{P}.2', timeout=300)
        res = dict(zip(asks, json.loads(got.stdout.strip().splitlines()[-1])))
        self.assertEqual(res[(W_, '/')][0], '200', res)
        self.assertEqual(res[(W_, '/')][1], 'hello from the worker, friend', 'its own X-Accel-Redirect did nothing')
        self.assertEqual(res[(W_, '/')][2], 'hello')
        self.assertEqual(res[(W_, '/origin/a')][0], '200')
        self.assertTrue(res[(W_, '/origin/a')][1].startswith('target t1 GET /origin/a'), res[(W_, '/origin/a')])
        self.assertEqual(res[(W_, '/origin/a')][2], 'hello', 'through the worker, to the target, and back')
        self.assertEqual(res[(W_, '/?q=<script>alert(1)</script>')][0], '403', 'the WAF blocked it')
        self.assertEqual(res[(W_, '/boom')][0], '503', 'a throw, fail closed')
        self.assertNotIn('boom', res[(W_, '/boom')][1])
        self.assertEqual(res[(O_, '/boom')][0], '200', 'a throw, fail open')
        self.assertTrue(res[(O_, '/boom')][1].startswith('target t1 GET /boom'), res[(O_, '/boom')])
        self.assertEqual(res[(O_, '/boom')][2], '', 'the target answered, not the worker')
        self.assertEqual(res[(W_, '/slow')][0], '503', 'over its time limit, fail closed')
        self.assertTrue(res[(O_, '/slow')][1].startswith('target t1 GET /slow'), res[(O_, '/slow')])
        self.assertEqual(res[(W_, '/out')][0], '200')
        self.assertTrue(res[(W_, '/out')][1].startswith('refused: '), res[(W_, '/out')])

        def lines():
            return docker('exec', worker, 'sh', '-c', 'cat /data/logs/web/*.jsonl 2>/dev/null', check=False).stdout
        self.wait_for('the worker\'s log lines', lambda: 'seen /out' in lines() and 'boom on purpose' in lines(), seconds=30)
        logged = lines()
        self.assertIn('seen /origin/a', logged)
        self.assertNotIn('script', logged, 'the request the WAF blocked never reached the worker')
        self.assertNotIn('alert', logged)

        probe = docker('exec', worker, 'sh', '-c', f'printf "GET / HTTP/1.0\\r\\n\\r\\n" | timeout 5 nc -w 3 {P}.10 8080', check=False)
        self.assertNotIn('target t1', probe.stdout, 'the worker container cannot reach a target itself')
        me = docker('exec', worker, 'id', '-u').stdout.strip()
        self.assertEqual(me, '10007')
        self.assertNotEqual(docker('exec', worker, 'sh', '-c', 'touch /usr/x', check=False).returncode, 0, 'read-only')
        self.assertNotEqual(docker('exec', worker, 'sh', '-c', 'echo x > /conf/x', check=False).returncode, 0, 'the configuration is read-only')

        # a tampered generation is not run: the one before keeps running
        before = docker('exec', worker, 'cat', '/data/supervisor.status').stdout.splitlines()[0]
        docker('exec', exit_, 'sh', '-c', 'cd /var/lib/storageforge-edge-worker/conf && g=$(cat current) && cp -a $g g-00000000000000ff '
               '&& echo "// changed" >> g-00000000000000ff/web/code/index.js && echo g-00000000000000ff > current')
        self.wait_for('the supervisor saying it refused the generation',
                      lambda: 'does not match its SHA256SUMS' in docker('logs', worker, check=False).stdout, seconds=30)
        self.assertEqual(docker('exec', worker, 'cat', '/data/supervisor.status').stdout.splitlines()[0], before)


if __name__ == '__main__':
    unittest.main()
