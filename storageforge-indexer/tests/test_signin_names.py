"""More names than one to sign in by (authelia.sites): STORAGEFORGE_AUTH_DOMAIN, the extra names of STORAGEFORGE_AUTH_DOMAINS and the
stack's own name on its tailnet, STORAGEFORGE_TS_DOMAIN. What must hold:

    - each name is checked as the main one is (a name with a dot, no wildcard, no address), a tailnet name is one machine's full name
      and never the tailnet's suffix, and two names that would share a cookie are refused;
    - the sign-in service gets one session cookie per name, each with its portal on that name, the same secrets and users;
    - the proxy's server_name is exactly those names, written by the init-secrets service, and every other name or address reaches
      nothing that needs a sign-in;
    - the app believes a person signed in only on a request for one of those names, and a change only from a page of that same name;
    - the tailscale container says the name the tailnet gave it, and never guesses one.

With docker and the pinned image here, Authelia itself checks the configuration for three names. The three together on a live
network are test_authelia.LiveStack."""
from __future__ import annotations
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)

import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import signin
import test_authelia
import test_tailscale_stack as tsstack
from signin import CODE, sign_in
from storageforge_index import authelia, cli, identity, server, users
from storageforge_index.db import Database

ROOT = Path(__file__).resolve().parent.parent
DOCKER = ROOT / 'docker'
PW = 'a long enough password'
MAIN, ALSO, TAIL = 'sf.home.lan', 'nas.example.org', 'forge.tail1234.ts.net'
NAMES_ENV = ('STORAGEFORGE_AUTH_DOMAIN', 'STORAGEFORGE_AUTH_DOMAINS', 'STORAGEFORGE_TS_DOMAIN', 'STORAGEFORGE_HTTPS_PORT')


class Base(unittest.TestCase):
    ENV: dict[str, str] = {}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfnames-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.where = self.tmp / 'authelia'
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_AUTHELIA_DIR': str(self.where), 'STORAGEFORGE_DATA_DIR': str(self.tmp)})
        env.start()
        self.addCleanup(env.stop)
        for k in ('STORAGEFORGE_AUTHELIA_TLS_DIR', 'STORAGEFORGE_BREAKGLASS_SOCKET', *NAMES_ENV):
            os.environ.pop(k, None)
        os.environ.update(self.ENV)
        self.db = Database(f'sqlite:///{self.tmp}/idx.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)

    def cli(self, *args) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch('sys.stdin', io.StringIO('')):
            code = cli.main(['--db', self.db.url, *args])
        return code, out.getvalue(), err.getvalue()


# ── the names ───────────────────────────────────────────────────────
class Names(unittest.TestCase):
    def test_one_name_is_what_it_always_was(self):
        self.assertEqual(authelia.sites(MAIN, 8443), [(MAIN, 8443)])
        self.assertEqual(authelia.sites('SF.Home.Lan.', '8443', '', ''), [(MAIN, 8443)])
        self.assertEqual(authelia.sites_from_env({}), [], 'no sign-in service: no names')
        self.assertEqual(authelia.sites_from_env({'STORAGEFORGE_AUTH_DOMAIN': MAIN}), [(MAIN, 8443)])

    def test_the_extra_names_are_on_the_same_port_and_the_tailnet_s_on_443(self):
        got = authelia.sites(MAIN, 9443, f'{ALSO}, Forge.Office.Example. {ALSO}', TAIL.upper() + '.')
        self.assertEqual(got, [(MAIN, 9443), (ALSO, 9443), ('forge.office.example', 9443), (TAIL, 443)])
        env = {'STORAGEFORGE_AUTH_DOMAIN': MAIN, 'STORAGEFORGE_AUTH_DOMAINS': f'{ALSO},{MAIN}', 'STORAGEFORGE_TS_DOMAIN': TAIL, 'STORAGEFORGE_HTTPS_PORT': '443'}
        self.assertEqual(authelia.sites_from_env(env), [(MAIN, 443), (ALSO, 443), (TAIL, 443)], 'a name given twice counts once')
        self.assertEqual(authelia.sites(MAIN, 8443, [ALSO]), [(MAIN, 8443), (ALSO, 8443)], 'a list, as site.json keeps it')

    def test_names_that_are_not_names_are_refused_like_the_main_one(self):
        for extra in ('nas', 'localhost', '192.168.1.10', '*.example.org', '.example.org', 'bad_name.lan', 'nas.example.org:8443',
                      'https://nas.example.org', 'nas.example.org/x', '[::1]', 'a..b', 'x.' + 'y' * 64 + '.org', 'nas.example.org;x.y'):
            with self.assertRaises(authelia.AutheliaError, msg=extra):
                authelia.sites(MAIN, 8443, extra)
        for port in (0, 70000, -1):
            with self.assertRaises(authelia.AutheliaError, msg=port):
                authelia.sites(MAIN, port)
        with self.assertRaises(authelia.AutheliaError):
            authelia.sites_from_env({'STORAGEFORGE_AUTH_DOMAIN': MAIN, 'STORAGEFORGE_HTTPS_PORT': 'web'})
        with self.assertRaises(authelia.AutheliaError):
            authelia.sites(MAIN, 8443, ','.join(f'n{i}.example.org' for i in range(authelia.MAX_NAMES)))

    def test_a_name_inside_another_would_share_its_cookie_and_is_refused(self):
        for main, extra in ((MAIN, 'a.sf.home.lan'), (MAIN, 'home.lan'), (MAIN, f'{ALSO},x.{ALSO}')):
            with self.assertRaisesRegex(authelia.AutheliaError, 'is inside', msg=extra):
                authelia.sites(main, 8443, extra)
        with self.assertRaisesRegex(authelia.AutheliaError, 'is inside'):
            authelia.sites(MAIN, 8443, f'x.{TAIL}', TAIL)
        self.assertEqual(len(authelia.sites(MAIN, 8443, 'nas.home.lan')), 2, 'a sibling is its own name')
        self.assertEqual(len(authelia.sites(MAIN, 8443, 'notsf.home.lan,xsf.home.lan')), 3, 'only a whole label counts as inside')

    def test_a_tailnet_name_is_one_machine_s_full_name_never_the_tailnet(self):
        # the pinned Authelia takes tail1234.ts.net as a cookie domain (only ts.net is a public suffix to it): it is refused here
        for bad in ('ts.net', 'tail1234.ts.net', 'tailnet-name.ts.net'):
            for call in (lambda: authelia.sites(MAIN, 8443, '', bad), lambda: authelia.sites(MAIN, 8443, bad), lambda: authelia.sites(bad, 8443)):
                with self.assertRaisesRegex(authelia.AutheliaError, 'whole tailnet|not a domain name', msg=bad):
                    call()
        for bad in ('forge.example.org', 'forge.tail1234.ts.net.example.org', 'forge.tail1234.tsxnet', 'forge.ts.net.'):
            with self.assertRaises(authelia.AutheliaError, msg=bad):
                authelia.sites(MAIN, 8443, '', bad)
        # the stack's tailnet name among the extra ones too (typed there before the installer wrote STORAGEFORGE_TS_DOMAIN): it is the
        # tailnet's, on 443, and the deploy goes on; as the main name it is refused unless the published port is 443 as well
        self.assertEqual(authelia.sites(MAIN, 8443, f'{ALSO},{TAIL}', TAIL), [(MAIN, 8443), (ALSO, 8443), (TAIL, 443)])
        self.assertEqual(authelia.sites_from_env({'STORAGEFORGE_AUTH_DOMAIN': MAIN, 'STORAGEFORGE_AUTH_DOMAINS': TAIL.upper(), 'STORAGEFORGE_TS_DOMAIN': TAIL}),
                         [(MAIN, 8443), (TAIL, 443)])
        with self.assertRaisesRegex(authelia.AutheliaError, 'STORAGEFORGE_TS_DOMAIN'):
            authelia.sites(TAIL, 8443, '', TAIL)
        self.assertEqual(authelia.sites(TAIL, 443, ALSO, TAIL), [(TAIL, 443), (ALSO, 443)])
        with self.assertRaisesRegex(authelia.AutheliaError, 'STORAGEFORGE_TS_DOMAIN'):
            authelia.check_domain('tail1234.ts.net')                  # the hint names where the stack's own tailnet name goes
        self.assertEqual(authelia.sites(MAIN, 8443, 'host.tail1234.ts.net'), [(MAIN, 8443), ('host.tail1234.ts.net', 8443)],
                         "the machine's own tailnet name, reaching the published port, is an extra name like another")

    def test_a_host_or_an_origin_is_a_sign_in_name_only_when_it_is_exactly_one(self):
        names = authelia.sites(MAIN, 8443, ALSO, TAIL)
        for host, want in ((MAIN, (MAIN, 8443)), ('SF.Home.Lan:8443', (MAIN, 8443)), (MAIN + '.', (MAIN, 8443)), (MAIN + ':1', (MAIN, 8443)),
                           (TAIL, (TAIL, 443)), (ALSO + ':8443', (ALSO, 8443)),
                           ('x.' + MAIN, None), ('home.lan', None), ('evil' + MAIN, None), (MAIN + '.evil.example', None), ('10.0.0.5:8443', None),
                           ('[::1]:8443', None), ('', None), ('tail1234.ts.net', None), (f'{MAIN}@evil.example', None), (f'evil.example#{MAIN}', None)):
            self.assertEqual(authelia.site_of(host, names), want, host)
        for origin, want in ((f'https://{MAIN}:8443', (MAIN, 8443)), (f'https://{TAIL}', (TAIL, 443)), (f'https://{MAIN}', (MAIN, 8443)),
                             (f'http://{MAIN}:8443', None), (f'ftp://{MAIN}', None), ('null', None), ('', None), (f'https://x.{MAIN}', None), (f'https://{MAIN}.evil.example', None),
                             (f'https://{MAIN}:8443/path', None), (f'https://user@{MAIN}', None), (f'https://{MAIN}:port', None),
                             ('https://evil.example', None), (f'https://evil.example#{MAIN}', None), (f'https://evil.example?{MAIN}', None)):
            self.assertEqual(authelia.origin_of(origin, names), want, origin)


# ── the sign-in service's configuration ─────────────────────────────
class Configuration(Base):
    def cookies(self):
        return yaml.safe_load((self.where / 'configuration.yml').read_text())['session']['cookies']

    def test_one_name_gets_one_cookie(self):
        got = authelia.write(self.where, MAIN, 8443, identity.DEFAULT_GROUPS)
        self.assertEqual((got['url'], got['urls']), ('https://sf.home.lan:8443', ['https://sf.home.lan:8443']))
        self.assertEqual(self.cookies(), [{'domain': MAIN, 'authelia_url': 'https://sf.home.lan:8443/authelia',
                                           'default_redirection_url': 'https://sf.home.lan:8443/'}])
        cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
        self.assertEqual([r['domain'] for r in cfg['access_control']['rules']], [[MAIN], [MAIN]])

    def test_three_names_get_a_cookie_each_with_its_portal_on_that_name(self):
        got = authelia.write(self.where, MAIN, 8443, identity.DEFAULT_GROUPS, extra=f'{ALSO}', tailnet=TAIL)
        self.assertEqual(got['urls'], ['https://sf.home.lan:8443', 'https://nas.example.org:8443', 'https://forge.tail1234.ts.net'])
        self.assertEqual(self.cookies(), [
            {'domain': MAIN, 'authelia_url': 'https://sf.home.lan:8443/authelia', 'default_redirection_url': 'https://sf.home.lan:8443/'},
            {'domain': ALSO, 'authelia_url': 'https://nas.example.org:8443/authelia', 'default_redirection_url': 'https://nas.example.org:8443/'},
            {'domain': TAIL, 'authelia_url': 'https://forge.tail1234.ts.net/authelia', 'default_redirection_url': 'https://forge.tail1234.ts.net/'}])
        cfg = yaml.safe_load((self.where / 'configuration.yml').read_text())
        # each portal is on its own cookie's name: a browser is never sent to another name to sign in, and the cookie is the
        # machine's own name, not the tailnet's
        for c in cfg['session']['cookies']:
            for key in ('authelia_url', 'default_redirection_url'):
                self.assertEqual(re.match(r'https://([^/:]+)', c[key])[1], c['domain'], c)
        self.assertNotIn('tail1234.ts.net', [c['domain'] for c in cfg['session']['cookies']])
        self.assertEqual(cfg['session']['name'], authelia.COOKIE)
        self.assertEqual(cfg['session']['same_site'], 'strict')
        # the same rule for every name, and nothing else gets through
        self.assertEqual(cfg['access_control']['default_policy'], 'deny')
        self.assertEqual([(r['domain'], r['policy']) for r in cfg['access_control']['rules']], [([MAIN, ALSO, TAIL], 'one_factor'),
                                                                                              ([MAIN, ALSO, TAIL], 'two_factor')])
        self.assertNotIn('*', json.dumps(cfg['access_control']) + json.dumps(cfg['session']))
        # one set of secrets and users, whatever the number of names
        self.assertEqual(sorted(p.name for p in (self.where / 'secrets').iterdir()), sorted(authelia.SECRETS))
        self.assertEqual(cfg['authentication_backend']['file']['path'], '/config/users_database.yml')
        self.assertEqual(authelia.site(self.where)['extra'], [ALSO])
        self.assertEqual(authelia.site(self.where)['tailnet'], TAIL)

    def test_the_names_stay_when_the_group_mapping_writes_the_configuration_again(self):
        authelia.write(self.where, MAIN, 8443, identity.DEFAULT_GROUPS, extra=ALSO, tailnet=TAIL)
        before = self.cookies()
        self.assertTrue(authelia.rewrite(self.where, {'it': 'admin'}))
        self.assertEqual(self.cookies(), before)
        # and a start with fewer names takes them away again: the configuration is the environment's, each time
        authelia.write(self.where, MAIN, 8443, identity.DEFAULT_GROUPS)
        self.assertEqual([c['domain'] for c in self.cookies()], [MAIN])
        self.assertEqual((authelia.site(self.where)['extra'], authelia.site(self.where)['tailnet']), ([], ''))

    def test_a_bad_name_writes_nothing(self):
        for kw in ({'extra': '10.0.0.1'}, {'extra': '*.example.org'}, {'extra': 'a.sf.home.lan'}, {'tailnet': 'tail1234.ts.net'}, {'tailnet': ALSO}):
            with self.assertRaises(authelia.AutheliaError, msg=kw):
                authelia.write(self.where, MAIN, 8443, identity.DEFAULT_GROUPS, **kw)
        self.assertFalse(self.where.exists())

    def test_init_takes_the_names_as_the_entrypoint_gives_them(self):
        code, out, err = self.cli('authelia', 'init', '--domain', MAIN, '--port', '8443', '--also', f'{ALSO},forge.office.example', '--tailnet', TAIL)
        self.assertEqual(code, 0, err)
        self.assertIn('https://sf.home.lan:8443, https://nas.example.org:8443, https://forge.office.example:8443, https://forge.tail1234.ts.net', out)
        self.assertEqual([c['domain'] for c in self.cookies()], [MAIN, ALSO, 'forge.office.example', TAIL])
        code, out, _ = self.cli('authelia', 'names')
        self.assertEqual(out.splitlines(), ['https://sf.home.lan:8443', 'https://nas.example.org:8443', 'https://forge.office.example:8443',
                                            'https://forge.tail1234.ts.net   (on the tailnet)'])
        code, out, _ = self.cli('authelia', 'names', '--json')
        self.assertEqual([(n['name'], n['port'], n['tailnet']) for n in json.loads(out)],
                         [(MAIN, 8443, False), (ALSO, 8443, False), ('forge.office.example', 8443, False), (TAIL, 443, True)])
        # empty, as the entrypoint passes them when .env has neither
        code, out, err = self.cli('authelia', 'init', '--domain', MAIN, '--also', '', '--tailnet', '')
        self.assertEqual(code, 0, err)
        self.assertEqual([c['domain'] for c in self.cookies()], [MAIN])
        for args in (('--also', 'nas'), ('--also', '192.168.1.10'), ('--also', '*.home.lan'), ('--tailnet', 'tail1234.ts.net'), ('--also', 'x.sf.home.lan')):
            code, _, err = self.cli('authelia', 'init', '--domain', MAIN, *args)
            self.assertEqual(code, 2, args)
        self.assertEqual([c['domain'] for c in self.cookies()], [MAIN], 'a refused init left the configuration as it was')
        entry = (DOCKER / 'entrypoint.sh').read_text()
        self.assertIn('--also "${STORAGEFORGE_AUTH_DOMAINS:-}" --tailnet "${STORAGEFORGE_TS_DOMAIN:-}"', entry)


@unittest.skipUnless(test_authelia._docker_image_here(), f'needs docker and {test_authelia.IMAGE} here')
class AutheliaTakesThreeNames(Base):
    def test_validate_config_takes_a_cookie_per_name(self):
        authelia.write(self.where, MAIN, 8443, identity.DEFAULT_GROUPS, extra=f'{ALSO},nas.home.lan', tailnet=TAIL)
        authelia.write_assets(self.where, self.conn)
        authelia.add_user(self.where, 'alice', PW, ['admins'])
        name = f'signin-dom-validate-{os.getpid()}'
        r = subprocess.run(['docker', 'run', '--rm', '--name', name, '--network', 'none', '--read-only', '--user', f'{os.getuid()}:{os.getgid()}',
                            '-v', f'{self.where}:/config:ro', '-v', f'{self.where / "tls"}:/tls:ro', *test_authelia._env(), test_authelia.IMAGE,
                            'authelia', 'validate-config', '--config', '/config/configuration.yml'], capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('Configuration parsed and loaded successfully without errors', r.stdout + r.stderr)


# ── the proxy ───────────────────────────────────────────────────────
def servers(text: str) -> list[str]:
    """The server blocks of nginx-http.conf, comments gone."""
    text = re.sub(r'#[^\n]*', '', text)
    return re.findall(r'\n    server \{\n(.*?)\n    \}', text, re.S)


class Proxy(unittest.TestCase):
    def test_the_lines_nginx_includes_are_exactly_the_names(self):
        names = authelia.sites(MAIN, 9443, ALSO, TAIL)
        # the tailnet's name on the tailscale container's listener alone: on the published one it would outlive the node's holding it
        self.assertEqual(authelia.proxy_names(names, TAIL), {'signin_names.conf': f'server_name {MAIN} {ALSO};\n',
                                                             'signin_tail.conf': f'server_name {TAIL};\n',
                                                             'signin_else.conf': 'return 302 https://sf.home.lan:9443$request_uri;\n'})
        self.assertEqual(authelia.proxy_names(authelia.sites(MAIN, 9443, ALSO))['signin_tail.conf'], 'server_name no-sign-in-name.invalid;\n')
        self.assertEqual(authelia.proxy_names(authelia.sites(MAIN, 443))['signin_else.conf'], 'return 302 https://sf.home.lan$request_uri;\n')
        # the tailnet's name as the main one too (everything on 443): it is on the published listener as the main name
        self.assertEqual(authelia.proxy_names(authelia.sites(TAIL, 443, ALSO, TAIL), TAIL)['signin_names.conf'], f'server_name {TAIL} {ALSO};\n')
        none = authelia.proxy_names([])
        self.assertEqual(none, {'signin_names.conf': 'server_name no-sign-in-name.invalid;\n', 'signin_tail.conf': 'server_name no-sign-in-name.invalid;\n',
                                'signin_else.conf': 'return 421;\n'})
        # the longest name there is goes through to nginx, whose server_name hash must hold it (nginx-http.conf)
        long = '.'.join(['a' * 61] * 4) + '.lan'
        self.assertEqual(len(long), 251)
        self.assertIn(long, authelia.proxy_names(authelia.sites(long, 8443))['signin_names.conf'])
        for bad in ([('*.home.lan', 8443)], [('~^.*$', 8443)], [('_', 8443)], [('a.b; return 200', 8443)], [('a.b\nserver_name _', 8443)], [(MAIN, 0)]):
            with self.assertRaises(authelia.AutheliaError, msg=bad):
                authelia.proxy_names(bad)

    def test_the_first_server_answers_the_names_and_the_second_signs_nobody_in(self):
        conf = (DOCKER / 'nginx-http.conf').read_text()
        lan, tailnet, other = servers(conf)
        plain = re.sub(r'#[^\n]*', '', conf)
        # the only server_names anywhere are the lines the init-secrets service writes: nothing wider is built into the image
        self.assertEqual(re.findall(r'include\s+(\S*signin_\S+);', plain),
                         ['/run/secrets/signin_names.conf', '/run/secrets/signin_tail.conf', '/run/secrets/signin_else.conf'])
        for f in DOCKER.glob('nginx*.conf'):
            self.assertNotRegex(re.sub(r'#[^\n]*', '', f.read_text()), r'(?<![\w$])server_name\b', f.name)
        # each listener its own names: the published one never the tailnet's, the tailscale container's only the tailnet's
        self.assertEqual(re.findall(r'listen\s+([^;]+);', lan), ['8443 ssl'])
        self.assertEqual(re.findall(r'include\s+(\S*signin_\S+);', lan), ['/run/secrets/signin_names.conf'])
        self.assertEqual(re.findall(r'listen\s+([^;]+);', tailnet), ['8444 ssl'])
        self.assertEqual(re.findall(r'include\s+(\S*signin_\S+);', tailnet), ['/run/secrets/signin_tail.conf'])
        self.assertEqual(re.findall(r'listen\s+([^;]+);', other), ['8443 ssl default_server', '8444 ssl default_server'])
        for one in (lan, tailnet):
            self.assertNotIn('default_server', one)
            self.assertEqual(re.findall(r'include\s+(nginx-\S+);', one), ['nginx-shared.conf', 'nginx-signin.conf'], 'the same locations both')
        # a name of 253 characters, the longest authelia.DOMAIN takes: nginx's default bucket (64) holds one of 46, and it then does not start
        self.assertIn('{1,253}', authelia.DOMAIN.pattern)
        self.assertRegex(plain, r'\n    server_names_hash_bucket_size 512;')
        named = re.sub(r'#[^\n]*', '', (DOCKER / 'nginx-signin.conf').read_text())
        # the sign-in, the portal and the app's pages and API are in the named server alone
        for only in ('auth_request', 'authelia:9091', 'nginx-authelia-hop.conf', '$authelia_user', 'location /authelia'):
            self.assertIn(only, named)
            self.assertNotIn(only, other, only)
        self.assertNotIn('proxy_pass', other, 'what the other server passes on is only what both include')
        self.assertNotIn('Remote-', other)
        self.assertEqual(re.findall(r'include\s+(\S+);', other), ['nginx-shared.conf', '/run/secrets/signin_else.conf'])
        self.assertEqual(re.findall(r'location\s+([^{]+?)\s*\{', other), ['/api/', '/'])
        self.assertRegex(other, r'location /api/ \{\s*default_type application/json;\s*return 421 ')
        self.assertRegex(other, r'location / \{\s*include /run/secrets/signin_else.conf;\s*\}')
        # what both include: the routes past the sign-in, with every identity header blanked
        shared = re.sub(r'#[^\n]*', '', (DOCKER / 'nginx-shared.conf').read_text())
        self.assertEqual(re.findall(r'location\s+([^{]+?)\s*\{', shared),
                         ['~ ^/api/(jobs/report|jobs/state|scheduler/report|security/report|files-index/v1/(hosts|listing|search|duplicates|managed|refresh))$',
                          '~ ^/(healthz|sfnet/directory\\.json)$'])
        self.assertEqual(shared.count('proxy_set_header Remote-User "";'), 2)
        self.assertNotIn('auth_request', shared)
        # the portal address a browser is sent to comes from the request's own Host, which is one of the names
        self.assertEqual(set(re.findall(r'X-Original-URL (\S+);', named)), {'https://$http_host$request_uri'})
        self.assertIn('proxy_set_header Host $host;', (DOCKER / 'nginx-app-hop.conf').read_text(), 'the app is told the name without its port')

    def test_the_image_checks_the_configuration_with_names_of_its_own_and_ships_none(self):
        dockerfile = (ROOT / 'Dockerfile').read_text()
        self.assertIn('docker/nginx-shared.conf', dockerfile)
        self.assertIn("-e 's#/run/secrets/signin_#/check/signin_#' nginx-http.conf > /check/try-http.conf", dockerfile)
        self.assertIn('cp nginx.conf nginx-pq-only.conf nginx-http.conf nginx-shared.conf nginx-signin.conf /ok/', dockerfile)
        self.assertIn('docker/nginx-signin.conf', dockerfile)
        # nginx -t with names of the longest length there is, on both listeners (4 labels of 61 and a last one: 253 characters)
        self.assertIn("long=$(head -c 61 /dev/zero | tr '\\0' a)", dockerfile)
        self.assertIn("printf 'server_name sf.check.test other.check.test %s.%s.%s.%s.check;\\n' \"$long\" \"$long\" \"$long\" \"$long\" > /check/signin_names.conf", dockerfile)
        self.assertIn("printf 'server_name %s.%s.%s.%s.tsnet;\\n' \"$long\" \"$long\" \"$long\" \"$long\" > /check/signin_tail.conf", dockerfile)
        self.assertEqual(len('.'.join(['a' * 61] * 4) + '.check'), 253)
        self.assertNotRegex(dockerfile, r'signin_\w+\.conf\s+/ok', 'the names are the deploy\'s, never the image\'s')

    def test_compose_gives_the_names_to_what_is_set_up_from_them(self):
        d = yaml.safe_load((ROOT / 'docker-compose.yml').read_text())['services']
        for svc in ('init-secrets', 'storageforge'):
            for k in ('STORAGEFORGE_AUTH_DOMAIN', 'STORAGEFORGE_AUTH_DOMAINS', 'STORAGEFORGE_TS_DOMAIN', 'STORAGEFORGE_HTTPS_PORT'):
                self.assertIn(k, d[svc]['environment'], f'{svc}: {k}')
        self.assertEqual(d['storageforge']['environment']['STORAGEFORGE_AUTH_DOMAINS'], '${STORAGEFORGE_AUTH_DOMAINS:-}')
        self.assertEqual(d['storageforge']['environment']['STORAGEFORGE_TS_DOMAIN'], '${STORAGEFORGE_TS_DOMAIN:-}', 'empty unless set: never a default')
        self.assertEqual(d['tailscale']['environment']['STORAGEFORGE_TS_DOMAIN'], '${STORAGEFORGE_TS_DOMAIN:-}')
        # new names are taken by a deploy: the sign-in service and the proxy start again with the app that was made again for them
        self.assertEqual(d['authelia']['depends_on']['storageforge'], {'condition': 'service_healthy', 'restart': True})
        self.assertEqual(d['proxy']['depends_on']['storageforge'], {'condition': 'service_healthy', 'restart': True})


@unittest.skipUnless(shutil.which('openssl'), 'needs openssl')
class InitSecrets(unittest.TestCase):
    """docker/init-volumes.sh as test_authelia.StackSecret runs it, with the names in its environment and this Python as the image's."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sfnamesinit-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.app, self.proxy = self.tmp / 'secrets' / 'app', self.tmp / 'secrets' / 'proxy'
        for d in (self.app, self.proxy, self.tmp / 'seed', self.tmp / 'data', self.tmp / 'bin'):
            d.mkdir(parents=True)
        (self.tmp / 'bin' / 'python').write_text(f'#!/bin/sh\nexec {sys.executable} "$@"\n')     # the image's python, with the app in it
        (self.tmp / 'bin' / 'python').chmod(0o755)
        (self.tmp / 'bin' / 'hostname').write_text('#!/bin/sh\necho box\n')
        (self.tmp / 'bin' / 'hostname').chmod(0o755)

    def run_init(self, **env) -> subprocess.CompletedProcess:
        script = (DOCKER / 'init-volumes.sh').read_text()
        for old, new in (('/secrets/', f'{self.tmp}/secrets/'), ('SEED=/seed', f'SEED={self.tmp}/seed'), ('/app/data/', f'{self.tmp}/data/')):
            script = script.replace(old, new)
        script = script.replace('set -eu\n', 'set -eu\nchown() { :; }\n', 1)
        for d in self.tmp.glob('secrets/*'):
            d.chmod(0o700)
            for f in d.iterdir():
                if not f.is_symlink():            # as root's would be: a link the test plants is left as it is
                    f.chmod(0o700 if f.is_dir() else 0o600)
        e = {k: v for k, v in os.environ.items() if k not in NAMES_ENV and k != 'STORAGEFORGE_TLS_NAMES'}
        e.update(PATH=f'{self.tmp / "bin"}:{os.environ["PATH"]}', PYTHONPATH=str(ROOT), **env)
        return subprocess.run(['sh', '-c', script], capture_output=True, text=True, timeout=120, cwd=str(self.tmp), env=e)

    def sans(self) -> set[str]:
        r = subprocess.run(['openssl', 'x509', '-in', str(self.proxy / 'tls_cert'), '-noout', '-ext', 'subjectAltName'], capture_output=True, text=True)
        return {s.strip().replace('IP Address:', 'IP:') for s in r.stdout.split('\n', 1)[1].split(',')}

    def test_the_names_become_the_proxy_s_server_name_and_the_lan_ones_the_certificate_s(self):
        r = self.run_init(STORAGEFORGE_AUTH_DOMAIN='SF.home.lan', STORAGEFORGE_AUTH_DOMAINS=f'{ALSO}, forge.office.example',
                          STORAGEFORGE_TS_DOMAIN=TAIL, STORAGEFORGE_HTTPS_PORT='9443', STORAGEFORGE_TLS_NAMES=f'{ALSO},10.0.0.9')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.proxy / 'signin_names.conf').read_text(), f'server_name {MAIN} {ALSO} forge.office.example;\n')
        self.assertEqual((self.proxy / 'signin_tail.conf').read_text(), f'server_name {TAIL};\n')
        self.assertEqual((self.proxy / 'signin_else.conf').read_text(), 'return 302 https://sf.home.lan:9443$request_uri;\n')
        for name in ('signin_names.conf', 'signin_tail.conf', 'signin_else.conf'):
            self.assertEqual(stat.S_IMODE((self.proxy / name).stat().st_mode), 0o440, name)    # root's, nginx's group reads it
        sans = self.sans()
        for name in (MAIN, ALSO, 'forge.office.example'):
            self.assertIn(f'DNS:{name}', sans)
        self.assertIn('IP:10.0.0.9', sans)
        self.assertFalse([s for s in sans if 'ts.net' in s], "the tailnet's name is served with tailscale's certificate, not this one")
        self.assertFalse([s for s in sans if 'localhost' in s or s in ('IP:127.0.0.1', 'IP:0:0:0:0:0:0:0:1')], 'the web authority vouches for no loopback name')
        self.assertIn(f'people sign in by: {MAIN} {ALSO} forge.office.example, and on the tailnet {TAIL}', r.stderr)
        self.assertNotIn('does not', r.stderr)
        self.assertIn('install the authority from Setup or https://sf.home.lan:9443/ca', r.stderr)
        cert = (self.proxy / 'tls_cert').read_bytes()
        # the next deploy, with one name fewer and one more: the lines follow, the certificate stays (the authority does not cover the
        # new name, so devices would need a new authority), and what it lacks is said
        r = self.run_init(STORAGEFORGE_AUTH_DOMAIN=MAIN, STORAGEFORGE_AUTH_DOMAINS='new.example.org')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.proxy / 'signin_names.conf').read_text(), f'server_name {MAIN} new.example.org;\n')
        self.assertEqual((self.proxy / 'signin_tail.conf').read_text(), 'server_name no-sign-in-name.invalid;\n')
        self.assertEqual((self.proxy / 'signin_else.conf').read_text(), 'return 302 https://sf.home.lan:8443$request_uri;\n')
        self.assertIn('warning: the web authority does not cover new.example.org', r.stderr)
        self.assertNotIn(f'does not cover {MAIN}', r.stderr)
        self.proxy.joinpath('tls_cert').chmod(0o600)
        self.assertEqual((self.proxy / 'tls_cert').read_bytes(), cert)

    def test_an_upgrade_keeps_its_certificate_byte_for_byte_and_hosts_trust_the_authority_of_a_new_one(self):
        """An install from before the web authority: its self-signed certificate (in the volume, or seeded from ./secrets) is kept
        as it is by every deploy until someone asks to switch, and nothing fails. A fresh one gives hosts the authority to trust."""
        seed = self.tmp / 'seed'
        made = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '825',
                               '-subj', '/CN=old', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:box',
                               '-keyout', str(seed / 'tls_key'), '-out', str(seed / 'tls_cert')], capture_output=True, text=True)
        self.assertEqual(made.returncode, 0, made.stderr)
        cert, key = (seed / 'tls_cert').read_bytes(), (seed / 'tls_key').read_bytes()
        for _ in range(2):
            r = self.run_init(STORAGEFORGE_AUTH_DOMAIN=MAIN)
            self.assertEqual(r.returncode, 0, r.stderr)
            for f in ('tls_cert', 'tls_key'):
                (self.proxy / f).chmod(0o600)
            self.assertEqual(((self.proxy / 'tls_cert').read_bytes(), (self.proxy / 'tls_key').read_bytes()), (cert, key))
            (self.app / 'tls_cert').chmod(0o600)
            self.assertEqual((self.app / 'tls_cert').read_bytes(), cert, 'hosts trust the certificate itself, as before')
            self.assertIn(f'warning: tls_cert does not name {MAIN}', r.stderr)
            self.assertNotIn('install the authority', r.stderr)
        self.assertEqual(json.loads((self.tmp / 'secrets' / 'tlsreq' / 'public' / 'state.json').read_text())['mode'], 'self-signed')
        self.assertFalse((self.tmp / 'secrets' / 'webca' / 'ca.key').exists())

    def test_a_fresh_install_gives_hosts_the_authority_which_outlives_every_reissue(self):
        r = self.run_init(STORAGEFORGE_AUTH_DOMAIN=MAIN)
        self.assertEqual(r.returncode, 0, r.stderr)
        (self.app / 'tls_cert').chmod(0o600)
        self.assertEqual((self.app / 'tls_cert').read_bytes(), (self.tmp / 'secrets' / 'webca' / 'ca.crt').read_bytes())
        self.assertEqual(stat.S_IMODE((self.tmp / 'secrets' / 'webca' / 'ca.key').stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.tmp / 'secrets' / 'tlsreq' / 'requests').stat().st_mode), 0o730)

    def test_sf_tls_is_root_s_and_sticky_and_a_failed_tls_init_does_not_fail_an_upgrade(self):
        """The tls-signer (nginx's uid) may replace the certificate and its key and nothing else in sf-tls: the folder is root's,
        group 101, sticky; the lines nginx includes are root's 0440. (Owners are the real script's chown lines, a no-op here: the
        gated RuntimeStack test tries them as uid 101.) And when tls init cannot run at all, an install with a certificate deploys."""
        r = self.run_init(STORAGEFORGE_AUTH_DOMAIN=MAIN)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(stat.S_IMODE(self.proxy.stat().st_mode), 0o1770)
        for name in ('proxy_auth.conf', 'signin_names.conf', 'signin_tail.conf', 'signin_else.conf'):
            self.assertEqual(stat.S_IMODE((self.proxy / name).stat().st_mode), 0o440, name)
        for name in ('tls_cert', 'tls_key'):
            self.assertEqual(stat.S_IMODE((self.proxy / name).stat().st_mode), 0o400, name)
        script = (DOCKER / 'init-volumes.sh').read_text()
        self.assertIn('own root:101 1770 "$PROXY"\nown root:101 0440 "$PROXY"/*\nown 101:101 0400 "$PROXY/tls_cert" "$PROXY/tls_key"', script)
        self.assertIn('chown -h "$o" "$f"', script, 'never through a link')
        # a deploy where tls init fails (here: no Python for it) and nothing it makes exists yet, but a certificate does
        shutil.rmtree(self.tmp / 'secrets' / 'tlsreq')
        shutil.rmtree(self.tmp / 'secrets' / 'webca')
        (self.tmp / 'bin' / 'python').write_text(f'#!/bin/sh\ncase "$*" in *storageforge_index\ tls*) exit 1 ;; esac\nexec {sys.executable} "$@"\n')
        r = self.run_init(STORAGEFORGE_AUTH_DOMAIN=MAIN)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('the web certificate was kept as it is', r.stderr)
        self.assertTrue((self.tmp / 'secrets' / 'tlsreq' / 'requests').is_dir())
        self.assertEqual(stat.S_IMODE((self.tmp / 'secrets' / 'tlsreq' / 'requests').stat().st_mode), 0o730)

    def test_links_the_signer_could_plant_are_removed_and_never_followed(self):
        """sf-tls, sf-webca and sf-tlsreq are writable by the tls-signer's uid; init-volumes.sh runs as root. A link there to a file of
        the init container (here: one outside the volumes), a dangling tls_cert link (with a seed to copy), a FIFO and a folder are
        removed and logged before anything is written, copied, chowned or chmodded, and the deploy goes on."""
        r = self.run_init(STORAGEFORGE_AUTH_DOMAIN=MAIN)
        self.assertEqual(r.returncode, 0, r.stderr)
        outside = self.tmp / 'outside'
        outside.write_text('precious')
        outside.chmod(0o640)
        made = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '30',
                               '-subj', '/CN=seed', '-keyout', str(self.tmp / 'seed' / 'tls_key'), '-out', str(self.tmp / 'seed' / 'tls_cert')],
                              capture_output=True, text=True)
        self.assertEqual(made.returncode, 0, made.stderr)
        webca_dir, public = self.tmp / 'secrets' / 'webca', self.tmp / 'secrets' / 'tlsreq' / 'public'
        for f in (self.proxy / 'tls_cert', self.proxy / 'tls_key', self.proxy / 'proxy_auth.conf', public / 'ca.crt', webca_dir / 'ca.crt'):
            f.chmod(0o600)
            f.unlink()
        (self.proxy / 'tls_cert').symlink_to(self.tmp / 'nowhere')            # dangling: the seed copy must not write through it
        (self.proxy / 'tls_key').symlink_to(outside)
        (self.proxy / 'proxy_auth.conf').symlink_to(outside)
        (self.proxy / 'x').symlink_to(outside)
        os.mkfifo(self.proxy / 'fifo')
        (self.proxy / 'folder').mkdir()
        (public / 'ca.crt').symlink_to(outside)
        (webca_dir / 'ca.crt').symlink_to(outside)
        r = self.run_init(STORAGEFORGE_AUTH_DOMAIN=MAIN)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((outside.read_text(), stat.S_IMODE(outside.stat().st_mode)), ('precious', 0o640), 'the target is untouched')
        self.assertFalse((self.tmp / 'nowhere').exists(), 'nothing written through the dangling link')
        for f in (self.proxy / 'x', self.proxy / 'fifo', self.proxy / 'folder'):
            self.assertFalse(f.exists() or f.is_symlink(), f)
            self.assertIn(f'warning: removed {f}', r.stderr)
        for f in (self.proxy / 'tls_cert', self.proxy / 'tls_key', self.proxy / 'proxy_auth.conf', public / 'ca.crt'):
            self.assertFalse(f.is_symlink(), f)
        self.assertIn('tls_cert copied from ./secrets', r.stderr)
        (self.app / 'tls_cert').chmod(0o600)
        self.assertNotIn('precious', (self.app / 'tls_cert').read_text())

    def test_a_name_that_is_not_one_stops_the_deploy(self):
        for env, why in (({'STORAGEFORGE_AUTH_DOMAINS': '*.home.lan'}, 'not a domain name'), ({'STORAGEFORGE_AUTH_DOMAINS': '10.0.0.1'}, 'not a domain name'),
                         ({'STORAGEFORGE_AUTH_DOMAINS': 'a.sf.home.lan'}, 'is inside'), ({'STORAGEFORGE_TS_DOMAIN': 'tail1234.ts.net'}, 'whole tailnet'),
                         ({'STORAGEFORGE_TS_DOMAIN': 'nas.example.org'}, 'not a name on a tailnet'), ({'STORAGEFORGE_HTTPS_PORT': 'web'}, 'not a port')):
            r = self.run_init(STORAGEFORGE_AUTH_DOMAIN=MAIN, **env)
            self.assertEqual(r.returncode, 64, env)
            self.assertIn(why, r.stderr, env)
            self.assertFalse((self.proxy / 'signin_names.conf').exists(), env)
            self.assertFalse((self.proxy / 'tls_cert').exists(), 'nothing after it was made either')

    def test_without_a_sign_in_name_the_proxy_answers_the_sign_in_to_no_name(self):
        r = self.run_init()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.proxy / 'signin_names.conf').read_text(), 'server_name no-sign-in-name.invalid;\n')
        self.assertEqual((self.proxy / 'signin_tail.conf').read_text(), 'server_name no-sign-in-name.invalid;\n')
        self.assertEqual((self.proxy / 'signin_else.conf').read_text(), 'return 421;\n')
        self.assertEqual(authelia.proxy_names([]), {n: (self.proxy / n).read_text() for n in ('signin_names.conf', 'signin_tail.conf', 'signin_else.conf')},
                         'the same three lines as the code writes')


# ── the app ─────────────────────────────────────────────────────────
class App(Base):
    ENV = {'STORAGEFORGE_AUTH_DOMAIN': MAIN, 'STORAGEFORGE_AUTH_DOMAINS': ALSO, 'STORAGEFORGE_TS_DOMAIN': TAIL}

    def setUp(self):
        super().setUp()
        users.create(self.conn, 'root', PW, 'admin')
        self.web = server.create_app(server.App(self.db), 's' * 48)
        self.c = self.web.test_client()
        sign_in(self.c, 'root', fresh=False)
        for host in (MAIN, ALSO, TAIL):             # the sign-in service's cookie, which a browser holds for each name it signed in at
            self.c.set_cookie(authelia.COOKIE, signin.COOKIE_VALUE, domain=host)

    def get(self, host, path='/api/me', **kw):
        return self.c.get(path, base_url=f'https://{host}', **kw)

    def test_a_person_is_signed_in_only_on_a_request_for_a_sign_in_name(self):
        for host in (MAIN, ALSO, TAIL, MAIN.upper(), f'{MAIN}:8443', f'{MAIN}.'):
            r = self.get(host)
            self.assertEqual((r.status_code, r.get_json().get('username')), (200, 'root'), host)
        logins = "SELECT count(*) FROM audit_log WHERE action = 'web.login'"
        before = self.conn.scalar(logins)
        self.assertGreaterEqual(before, 3, 'a session here for each name the browser came by')
        for host in ('evil.example', f'x.{MAIN}', 'home.lan', f'{MAIN}.evil.example', f'evil{MAIN}', '10.0.0.5', '10.0.0.5:8443', 'localhost',
                     'tail1234.ts.net', f'other.{TAIL.split(".", 1)[1]}', '[::1]'):
            for path in ('/api/me', '/api/hosts', '/', '/planner'):
                r = self.get(host, path)
                self.assertEqual(r.status_code, 403, f'{host} {path}')
            self.assertIn('not one people sign in by', self.get(host).get_json()['error'])
        self.assertEqual(self.conn.scalar(logins), before, 'nobody was signed in by another name')

    def test_what_needs_no_sign_in_answers_by_any_address(self):
        anon = self.web.test_client()
        for host in ('10.0.0.5:8443', 'evil.example', MAIN):
            self.assertEqual(anon.get('/healthz', base_url=f'https://{host}').status_code, 200, host)
            r = anon.post('/api/jobs/report', json={'x': 1}, base_url=f'https://{host}')
            self.assertEqual(r.status_code, 401, f'{host}: the report route answers, and wants its own token')
            self.assertEqual(anon.get('/api/me', base_url=f'https://{host}').status_code, 401)

    def test_a_change_counts_only_from_a_page_of_the_same_name(self):
        post = lambda host, origin, **h: self.c.post('/api/logout', base_url=f'https://{host}', headers={'Origin': origin, **h} if origin else h)  # noqa: E731
        for host, origin in ((MAIN, f'https://{MAIN}:8443'), (TAIL, f'https://{TAIL}'), (ALSO, f'https://{ALSO}:8443'), (MAIN, None)):
            self.assertEqual(post(host, origin).status_code, 200, (host, origin))
            sign_in(self.c, 'root', fresh=False)
        for host, origin in ((MAIN, f'https://{ALSO}:8443'), (MAIN, f'https://{TAIL}'), (TAIL, f'https://{MAIN}:8443'), (MAIN, 'https://evil.example'),
                             (MAIN, f'https://x.{MAIN}:8443'), (MAIN, f'https://{MAIN}.evil.example'), (MAIN, 'null'), (MAIN, f'http://{MAIN}:8443'),
                             (TAIL, 'https://other.tail1234.ts.net'), (TAIL, 'https://tail1234.ts.net')):
            r = post(host, origin)
            self.assertEqual((r.status_code, r.get_json()['error']), (403, 'this request came from another site'), (host, origin))
        # what browsers say of every request still decides for a page on another port of the same name
        self.assertEqual(post(MAIN, f'https://{MAIN}:9000', **{'Sec-Fetch-Site': 'same-site'}).status_code, 403)
        self.assertEqual(post(MAIN, f'https://{MAIN}:8443', **{'Sec-Fetch-Site': 'same-origin'}).status_code, 200)
        sign_in(self.c, 'root', fresh=False)
        self.assertEqual(post(MAIN, f'https://{ALSO}:8443', **{'Sec-Fetch-Site': 'same-origin'}).status_code, 403, 'a header that says same-origin is not enough')
        self.assertEqual(self.get(MAIN, headers={'Origin': 'https://evil.example'}).status_code, 200, 'reading changes nothing')

    def test_a_second_factor_goes_to_the_session_of_the_name_the_browser_came_by(self):
        seen = []

        def send(method, url, headers, body):
            seen.append(headers)
            return signin.fake_authelia(method, url, headers, body)
        for host, public in ((MAIN, 'https://sf.home.lan:8443'), (ALSO, 'https://nas.example.org:8443'), (TAIL, 'https://forge.tail1234.ts.net')):
            self.web.config['SF_AUTHELIA_SEND'] = send
            r = self.c.post('/api/reauth', json={'method': 'totp', 'code': CODE}, base_url=f'https://{host}')
            self.assertEqual(r.status_code, 200, host)
            self.assertEqual((seen[-1]['Origin'], seen[-1]['X-Forwarded-Host']), (public, public.split('://')[1]), host)

    def test_the_portal_is_called_by_the_name_it_was_opened_by(self):
        seen = {}

        def text(lang, ns, name, **kw):
            seen['name'] = name
            return {'x': name}
        with mock.patch.object(authelia, 'portal_text', text):
            anon = self.web.test_client()
            for host in (MAIN, TAIL):
                self.assertEqual(anon.get('/sign-in/locales/en/portal.json', base_url=f'https://{host}').status_code, 200)
                self.assertEqual(seen['name'], host)

    def test_the_break_glass_copy_and_a_server_with_no_name_set_are_as_before(self):
        for k in NAMES_ENV:
            os.environ.pop(k, None)
        web = server.create_app(server.App(self.db), 's' * 48)
        c = web.test_client()
        sign_in(c, 'root', fresh=False)
        self.assertEqual(c.get('/api/me', base_url='https://anything.example').status_code, 200, 'no name set: the Host is the proxy\'s to check')
        os.environ.update(self.ENV)
        bg = server.create_app(server.App(self.db), 'b' * 48, breakglass_mode=True)
        self.assertEqual(bg.test_client().get('/login', base_url='http://localhost:8442').status_code, 200)

    def test_names_that_are_not_names_sign_nobody_in(self):
        os.environ['STORAGEFORGE_AUTH_DOMAINS'] = '*.home.lan'
        web = server.create_app(server.App(self.db), 's' * 48)
        c = web.test_client()
        sign_in(c, 'root', fresh=False)
        for host in (MAIN, ALSO, 'x.home.lan', authelia.NO_NAME, 'localhost'):
            self.assertEqual(c.get('/api/me', base_url=f'https://{host}').status_code, 403, host)


# ── the tailscale container ─────────────────────────────────────────
STATUS = '''{
  "Version": "1.80.0",
  "BackendState": "Running",
  "Self": {
    "HostName": "storageforge",
    "DNSName": "Storageforge-1.Tail1234.ts.net.",
    "TailscaleIPs": ["100.64.0.9"]
  },
  "CurrentTailnet": { "Name": "example.org", "MagicDNSSuffix": "tail1234.ts.net" }
}
'''


class Sidecar(unittest.TestCase):
    """It says the name the tailnet gave this node, and the line for .env when the stack does not have it: never a name of its own making.
    Run as test_tailscale_stack runs it, with a tailscale that also answers `status`."""
    run_it = tsstack.Entrypoint.run_it

    def setUp(self):
        tsstack.Entrypoint.setUp(self)
        (self.tmp / 'status.json').write_text(STATUS)
        (self.bin / 'tailscale').write_text(tsstack.STUBS['tailscale'].replace(
            'exit 0\n', f'case " $* " in *" status --json --peers=false "*) cat {self.tmp}/status.json ;; esac\nexit 0\n'))

    def test_joined_and_not_yet_named_it_says_the_line_for_env(self):
        r, _log = self.run_it(key='tskey-auth-x')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('web UI on the tailnet: https://storageforge-1.tail1234.ts.net, passed to https+insecure://proxy:8444', r.stdout)
        self.assertIn('nobody can sign in at https://storageforge-1.tail1234.ts.net yet', r.stdout)
        self.assertIn('tailscale: STORAGEFORGE_TS_DOMAIN=storageforge-1.tail1234.ts.net\n', r.stdout, 'the name the tailnet gave, not the one asked for')

    def test_a_name_in_env_that_is_not_this_node_s_is_not_served(self):
        # renamed, or joined again as storageforge-1: the stack still signs people in by the old name, which the tailnet may have given
        # another machine; served through this node, that machine could pass a session or a whole sign-in on by it
        r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_DOMAIN='storageforge.tail1234.ts.net')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('the web UI is not served on the tailnet: .env says STORAGEFORGE_TS_DOMAIN=storageforge.tail1234.ts.net, which is not this node\'s name', r.stdout)
        self.assertIn('tailscale: STORAGEFORGE_TS_DOMAIN=storageforge-1.tail1234.ts.net\n', r.stdout)
        self.assertNotIn('serve --bg', log)
        self.assertIn('serve reset', log, 'what a start before served is taken away too')
        self.assertNotIn('web UI on the tailnet:', r.stdout)

    def test_renamed_while_it_runs_it_stops_serving_and_named_back_it_serves_again(self):
        other = STATUS.replace('Storageforge-1', 'storageforge-2')
        (self.tmp / 'status2.json').write_text(other)
        # the first two answers have the name .env says, the next ones another (renamed in the admin console), then the first again
        (self.bin / 'tailscale').write_text(tsstack.STUBS['tailscale'].replace('exit 0\n', f"""case " $* " in *" status --json --peers=false "*)
  n=$(cat {self.tmp}/n 2>/dev/null || echo 0); n=$((n + 1)); echo $n > {self.tmp}/n
  if [ $n -ge 3 ] && [ $n -le 4 ]; then cat {self.tmp}/status2.json; else cat {self.tmp}/status.json; fi ;; esac
exit 0
"""))
        (self.bin / 'tailscaled').write_text(tsstack.STUBS['tailscaled'].replace('sleep 1', 'sleep 3'))     # long enough to be watched
        dev = self.tmp / 'netdev'
        dev.write_text('Inter-|   Receive\n face |bytes\n    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n')
        r, log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_DOMAIN='storageforge-1.tail1234.ts.net', STORAGEFORGE_TS_NETDEV=str(dev),
                             STORAGEFORGE_TS_WATCH_EVERY='0.05')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        serve = [line for line in log.splitlines() if ' serve ' in line]
        self.assertEqual([line.split(' serve ')[1].split()[0] for line in serve], ['--bg', 'reset', '--bg'], log)
        self.assertIn("which is not this node's name (storageforge-2.tail1234.ts.net)", r.stdout)

    def test_with_its_name_in_env_people_sign_in_there(self):
        r, _log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_DOMAIN='Storageforge-1.tail1234.ts.net.')
        self.assertIn('web UI on the tailnet: https://storageforge-1.tail1234.ts.net, passed to https+insecure://proxy:8444; people sign in there too', r.stdout)
        self.assertNotIn('nobody can sign in', r.stdout)

    def test_when_the_node_reports_no_name_none_is_made_up(self):
        (self.tmp / 'status.json').write_text('{"BackendState": "Running", "Self": {}}\n')
        r, _log = self.run_it(key='tskey-auth-x', STORAGEFORGE_TS_HOSTNAME='lab')
        self.assertIn('https://lab.<your tailnet>.ts.net', r.stdout)
        self.assertNotIn('STORAGEFORGE_TS_DOMAIN=', r.stdout)


if __name__ == '__main__':
    unittest.main()
