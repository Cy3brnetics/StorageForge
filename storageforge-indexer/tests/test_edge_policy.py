"""Per-resource PIN/password auth, layered edge rules (master, exit/entrance node, site node),
resource defaults, and entrance/site routing permissions."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import concurrent.futures
import http.client
import json
import re
import shutil
import subprocess
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path

from storageforge_edge import compile_nginx as cn, edgeexits, edgenet, edgepolicy, edgesites, exit as edgeexit, exitpin, plans

from edgefake import Edge
from test_edge_brand import PRODUCT


def _apply(ctl, conn, kind, params, perms=('change', 'settings'), actor='authelia:alice'):
    p = plans.make(ctl, conn, kind, params, actor, perms)
    return plans.apply(ctl, conn, p['id'], actor, perms)


class PinCryptoAndService(unittest.TestCase):
    def test_hash_verify_and_validation(self):
        for secret in ('1234', 'correct-horse-battery-staple!@#', 'a' * 128):
            h = exitpin.hash_pin(secret)
            self.assertTrue(exitpin.valid_hash(h))
            self.assertNotIn(secret, h)
            self.assertTrue(exitpin.verify_pin(secret, h))
            self.assertFalse(exitpin.verify_pin(secret + 'x', h))
        for bad in ('', '123', 'a' * 129, '12\n34', '12\x0034', 1234):
            with self.assertRaises(exitpin.PinError):
                exitpin.hash_pin(bad)

    def test_pin_auth_http_flow_cookies_lockout_and_rotation(self):
        tmp = Path(tempfile.mkdtemp(prefix='pin-test-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        h1 = exitpin.hash_pin('8429')
        v1 = exitpin.pin_version(h1)
        cfg = exitpin.parse(exitpin.config_text(
            {'files': {'hash': h1, 'ver': v1, 'ttl': 3600, 'label': 'Family PIN'}},
            brand='Acme Edge'))
        svc = exitpin.PinAuth(state=tmp, port=0, cfg=cfg)
        port = svc.start()
        self.addCleanup(svc.close)

        def req(method, path, headers=None, body=None):
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                c.request(method, path, body=body, headers=headers or {})
                r = c.getresponse()
                return r.status, dict(r.getheaders()), r.read()
            finally:
                c.close()

        base = {'X-Sfe-Resource': 'files', 'X-Forwarded-Host': 'files.example.org',
                'X-Forwarded-Proto': 'https', 'X-Real-IP': '198.51.100.10'}

        # Unknown resource fails closed with 403
        st, _, _ = req('GET', '/check', {**base, 'X-Sfe-Resource': 'unknown'})
        self.assertEqual(st, 403)

        # Unauthenticated check -> 401 + redirect location to /.sfe-pin?rd=...
        st, hdrs, _ = req('GET', '/check', {**base, 'X-Original-URI': '/docs/report.pdf'})
        self.assertEqual(st, 401)
        self.assertEqual(hdrs['Location'], 'https://files.example.org/.sfe-pin?rd=/docs/report.pdf')

        # Form renders white-labelled HTML with security headers and zero product name
        st, hdrs, body = req('GET', '/form?rd=/docs/report.pdf', base)
        self.assertEqual(st, 200)
        text = body.decode('utf-8')
        self.assertEqual(PRODUCT.findall(text), [])
        self.assertIn('Acme Edge', text)
        self.assertIn('Family PIN', text)
        self.assertEqual(hdrs['X-Frame-Options'], 'DENY')
        self.assertIn("frame-ancestors 'none'", hdrs['Content-Security-Policy'])
        m = re.search(r'name="csrf" value="([^"]+)"', text)
        self.assertTrue(m)
        csrf = m.group(1)

        # Bad CSRF rejected
        st, _, _ = req('POST', '/form', {**base, 'Content-Type': 'application/x-www-form-urlencoded'},
                       urllib.parse.urlencode({'pin': '8429', 'rd': '/docs/report.pdf', 'csrf': 'bad'}))
        self.assertEqual(st, 400)

        # Open redirect sanitized on valid login
        st, hdrs, _ = req('POST', '/form', {**base, 'Content-Type': 'application/x-www-form-urlencoded'},
                          urllib.parse.urlencode({'pin': '8429', 'rd': '//evil.example/steal', 'csrf': csrf}))
        self.assertEqual(st, 303)
        self.assertEqual(hdrs['Location'], '/')
        cookie = hdrs['Set-Cookie'].split(';', 1)[0]
        self.assertIn('HttpOnly', hdrs['Set-Cookie'])
        self.assertIn('Secure', hdrs['Set-Cookie'])

        # Valid cookie passes /check on matching host & resource
        st, hdrs, _ = req('GET', '/check', {**base, 'Cookie': cookie})
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get('X-Sfe-Pin-Auth'), 'ok')

        # Same cookie rejected on different host
        st, _, _ = req('GET', '/check', {**base, 'X-Forwarded-Host': 'other.example.org', 'Cookie': cookie})
        self.assertEqual(st, 401)

        # Rotating PIN invalidates old cookie immediately
        h2 = exitpin.hash_pin('new-passphrase!')
        v2 = exitpin.pin_version(h2)
        svc.sync(exitpin.parse(exitpin.config_text({'files': {'hash': h2, 'ver': v2, 'ttl': 3600, 'label': ''}})))
        st, _, _ = req('GET', '/check', {**base, 'Cookie': cookie})
        self.assertEqual(st, 401)

        # Brute-force lockout after 5 wrong tries from another client IP
        brute = {**base, 'X-Real-IP': '203.0.113.55', 'Content-Type': 'application/x-www-form-urlencoded'}
        for attempt in range(4):
            st, _, _ = req('POST', '/form', brute, urllib.parse.urlencode({'pin': 'wrong', 'rd': '/', 'csrf': csrf}))
            self.assertEqual(st, 401, f'attempt {attempt + 1}')
        st, hdrs, _ = req('POST', '/form', brute, urllib.parse.urlencode({'pin': 'wrong', 'rd': '/', 'csrf': csrf}))
        self.assertEqual(st, 429)
        self.assertIn('Retry-After', hdrs)

        # Even the right PIN is blocked while locked out
        st, _, _ = req('POST', '/form', brute, urllib.parse.urlencode({'pin': 'new-passphrase!', 'rd': '/', 'csrf': csrf}))
        self.assertEqual(st, 429)

        # Logout clears cookie
        st, hdrs, _ = req('GET', '/form?logout=1', base)
        self.assertEqual(st, 303)
        self.assertIn('Max-Age=0', hdrs['Set-Cookie'])


class PolicyPlansAndCompilation(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.e.join('exit1', 'exit')
        self.e.join('exit2', 'exit')
        self.e.join('site1', 'site')
        self.e.join('site2', 'site')
        with self.e.ctl.connect() as conn:
            _apply(self.e.ctl, conn, 'exit-endpoint', {'name': 'exit1', 'endpoint': '203.0.113.10'})
            _apply(self.e.ctl, conn, 'exit-endpoint', {'name': 'exit2', 'endpoint': '203.0.113.11'})
            _apply(self.e.ctl, conn, 'site-add', {'name': 'site1', 'allowed': ['192.168.1.10:443', '192.168.1.11:2222']})
            _apply(self.e.ctl, conn, 'site-add', {'name': 'site2', 'allowed': ['192.168.2.10:443']})

    def test_pin_profile_and_pin_set_never_store_plaintext_and_compile_to_exit(self):
        with self.e.ctl.connect() as conn:
            _apply(self.e.ctl, conn, 'resource-add', {
                'name': 'vault', 'domain': 'vault.example.org', 'protocol': 'https',
                'profile': 'pin', 'pin': 'MySecretPIN99', 'pin_label': 'Vault PIN', 'pin_ttl': 7200,
            })
            _apply(self.e.ctl, conn, 'resource-exit', {'name': 'vault', 'exits': ['exit1']})
            _apply(self.e.ctl, conn, 'target-add', {'resource': 'vault', 'site': 'site1', 'address': '192.168.1.10', 'port': 443})

            # Plaintext PIN must NEVER appear anywhere in SQLite tables
            for tbl in ('edge_plans', 'edge_resources', 'edge_audit'):
                rows = conn.execute(f'SELECT * FROM {tbl}').fetchall()
                self.assertNotIn('MySecretPIN99', json.dumps(rows), f'plaintext PIN leaked in {tbl}')

            # Compiled exit bundle has pinauth.json (mode 0600) and nginx config uses /.sfe-pin-check and /.sfe-pin
            net = edgenet.load(conn)
            lk = edgenet.links(conn)
            bfiles = dict((p, (m, c)) for p, m, c in edgeexits.bundle_files(conn, net, lk, 'exit1'))
            self.assertIn('exit/pinauth.json', bfiles)
            self.assertEqual(bfiles['exit/pinauth.json'][0], 0o600)
            pdoc = exitpin.parse(bfiles['exit/pinauth.json'][1])
            self.assertIn('vault', pdoc['resources'])
            self.assertTrue(exitpin.verify_pin('MySecretPIN99', pdoc['resources']['vault']['hash']))
            self.assertEqual(pdoc['resources']['vault']['ttl'], 7200)
            self.assertEqual(pdoc['resources']['vault']['label'], 'Vault PIN')

            http_conf = bfiles['exit/http/vault.conf'][1]
            self.assertIn('location = /.sfe-pin-check', http_conf)
            self.assertIn('location = /.sfe-pin', http_conf)
            self.assertIn('auth_request /.sfe-pin-check;', http_conf)
            self.assertIn('pin-ask.conf', http_conf)

            # Rotate via pin-set and verify allow-no-login rule bypasses PIN while default allow requires PIN
            _apply(self.e.ctl, conn, 'pin-set', {'resource': 'vault', 'pin': '7744', 'ttl': 1800, 'label': 'Short PIN'})
            _apply(self.e.ctl, conn, 'rules-set', {'resource': 'vault', 'rules': [
                {'action': 'allow-no-login', 'match': {'source': ['any'], 'path_exact': '/health'}},
                {'action': 'allow', 'match': {'source': ['any']}},
            ]})
            files = edgeexits.exit_files(conn, net, lk, 'exit1')
            pdoc2 = exitpin.parse(files['pinauth.json'])
            self.assertTrue(exitpin.verify_pin('7744', pdoc2['resources']['vault']['hash']))
            self.assertNotEqual(pdoc2['resources']['vault']['ver'], pdoc['resources']['vault']['ver'])
            self.assertIn('allow;', files['http/vault.conf'])
            self.assertIn('pin;', files['http/vault.conf'])

            # Clear PIN -> login resets to none and pinauth.json removed
            _apply(self.e.ctl, conn, 'pin-set', {'resource': 'vault', 'clear': True})
            files3 = edgeexits.exit_files(conn, net, lk, 'exit1')
            self.assertNotIn('pinauth.json', files3)
            self.assertEqual(edgeexits.resource_row(conn, 'vault')['login'], 'none')

            # login='pin' without a configured PIN fails closed and warns no-pin
            _apply(self.e.ctl, conn, 'resource-change', {'name': 'vault', 'login': 'pin'})
            files4 = edgeexits.exit_files(conn, net, lk, 'exit1')
            self.assertIn('if ($sfe_vault_verdict = pin) { return 403; }', files4['http/vault.conf'])
            self.assertIn('no-pin', {f['code'] for f in edgeexits.findings(conn, 'vault')})

    def test_layered_master_exit_and_site_rules_compile_into_strict_conjunction(self):
        with self.e.ctl.connect() as conn:
            _apply(self.e.ctl, conn, 'list-set', {'name': 'office', 'entries': ['198.51.100.0/24']})
            _apply(self.e.ctl, conn, 'resource-add', {'name': 'app', 'domain': 'app.example.org', 'profile': 'public'})
            _apply(self.e.ctl, conn, 'resource-exit', {'name': 'app', 'exits': ['exit1', 'exit2']})
            _apply(self.e.ctl, conn, 'target-add', {'resource': 'app', 'site': 'site1', 'address': '192.168.1.10', 'port': 443})

            # Set Master deny rule, Exit1 allowlist rule, and Site1 time-window + deny rule
            _apply(self.e.ctl, conn, 'policy-rules-set', {
                'scope': 'master',
                'rules': [{'action': 'deny', 'match': {'country': ['KP']}, 'close': True}],
            })
            _apply(self.e.ctl, conn, 'policy-rules-set', {
                'scope': 'exit:exit1',
                'rules': [{'action': 'allow', 'match': {'source': ['@office']}}],
            })
            _apply(self.e.ctl, conn, 'policy-rules-set', {
                'scope': 'site:site1',
                'rules': [{'action': 'allow', 'match': {'source': ['any'], 'days': ['mon', 'tue'], 'hours': '08:00-18:00'}}],
            })

            # List 'office' is now protected from deletion because exit:exit1 policy references it
            self.assertIn('policy:exit:exit1', edgeexits.used_by(conn, 'office'))
            with self.assertRaises(plans.PlanError):
                plans.make(self.e.ctl, conn, 'list-remove', {'name': 'office'}, 'authelia:alice', ('change', 'settings'))

            net = edgenet.load(conn)
            lk = edgenet.links(conn)

            # On exit1: Master (p0: deny-only -> default pass), Exit1 (p1: allowlist -> default deny), Site1 (p2: allowlist -> default deny)
            f1 = edgeexits.exit_files(conn, net, lk, 'exit1')
            conf1 = f1['http/app.conf']
            self.assertIn('# policy layer master: deny rules (default pass)', conf1)
            self.assertIn('# policy layer exit:exit1: allowlist (default deny)', conf1)
            self.assertIn('# policy layer site:site1: allowlist (default deny)', conf1)
            self.assertIn('map "${sfe__p0_app_verdict}:${sfe__p1_app_verdict}:${sfe__p2_app_verdict}:${sfe__res_app_verdict}" $sfe_app_verdict', conf1)
            self.assertIn('"~(?:^|:)close(?::|$)" close;', conf1)
            self.assertIn('"~(?:^|:)deny(?::|$)" deny;', conf1)
            self.assertIn('default deny;', conf1)

            # On exit2: Master + Site1 apply, NOT Exit1's node rules!
            f2 = edgeexits.exit_files(conn, net, lk, 'exit2')
            conf2 = f2['http/app.conf']
            self.assertIn('# policy layer master:', conf2)
            self.assertNotIn('policy layer exit:exit1', conf2)
            self.assertIn('# policy layer site:site1:', conf2)

            # On site1 connector: targets.conf and nftables enforce the site's time window directly!
            tconf = edgesites.site_files(conn, net, lk, 'site1')
            self.assertIn('window mon,tue 08:00-18:00', tconf)
            parsed = edgesites.parse_targets(tconf)
            nft_text = edgesites.nft_ruleset(parsed)
            self.assertIn('meta day { "Monday", "Tuesday" } meta hour "08:00"-"18:00"', nft_text)

            # Site blanket deny drops all forwards from targets.conf too
            _apply(self.e.ctl, conn, 'policy-rules-set', {
                'scope': 'site:site1',
                'rules': [{'action': 'deny', 'match': {'source': ['any']}}],
            })
            tconf2 = edgesites.site_files(conn, net, lk, 'site1')
            self.assertIn('policy block_all', tconf2)
            self.assertNotIn('forward app', tconf2)

    def test_resource_defaults_applied_to_new_resources(self):
        with self.e.ctl.connect() as conn:
            _apply(self.e.ctl, conn, 'resource-defaults-set', {
                'waf_mode': 'block', 'paranoia': 2, 'rate_limit': '10r/s', 'balance': 'least_conn',
                'profile': '', 'rules': [{'action': 'allow', 'match': {'source': ['198.51.100.0/24']}}],
            })
            _apply(self.e.ctl, conn, 'resource-add', {'name': 'wiki', 'domain': 'wiki.example.org', 'protocol': 'https'})
            row = edgeexits.resource_row(conn, 'wiki')
            self.assertEqual(row['paranoia'], 2)
            self.assertEqual(row['rate_limit'], '10r/s')
            self.assertEqual(row['balance'], 'least_conn')
            self.assertEqual(edgeexits.rules_of(conn, 'wiki'), [{'action': 'allow', 'match': {'source': ['198.51.100.0/24']}}])

    def test_entrance_and_site_routing_permissions_enforced_at_plan_link_exit_and_site(self):
        with self.e.ctl.connect() as conn:
            _apply(self.e.ctl, conn, 'resource-add', {'name': 'files', 'domain': 'files.example.org', 'profile': 'public'})
            _apply(self.e.ctl, conn, 'resource-add', {'name': 'admin-app', 'domain': 'admin.example.org', 'profile': 'public'})
            _apply(self.e.ctl, conn, 'target-add', {'resource': 'files', 'site': 'site1', 'address': '192.168.1.10', 'port': 443})
            _apply(self.e.ctl, conn, 'target-add', {'resource': 'admin-app', 'site': 'site2', 'address': '192.168.2.10', 'port': 443})

            # Restrict exit1 so it can ONLY route to site1 and resource 'files'
            _apply(self.e.ctl, conn, 'node-permissions-set', {
                'node': 'exit1', 'kind': 'exit', 'mode': 'allowlist',
                'allowed_sites': ['site1'], 'allowed_resources': ['files'],
            })

            # exit1 MAY route to 'files' (on site1)
            _apply(self.e.ctl, conn, 'resource-exit', {'name': 'files', 'exits': ['exit1']})

            # exit1 is REFUSED for 'admin-app' (unpermitted resource AND unpermitted site2)
            with self.assertRaises(plans.PlanError) as ctx:
                plans.make(self.e.ctl, conn, 'resource-exit', {'name': 'admin-app', 'exits': ['exit1']}, 'authelia:alice', ('change', 'settings'))
            self.assertEqual(ctx.exception.status, 403)

            # Adding a target on site2 to 'files' is REFUSED because exit1 cannot route to site2
            with self.assertRaises(plans.PlanError) as ctx:
                plans.make(self.e.ctl, conn, 'target-add',
                           {'resource': 'files', 'site': 'site2', 'address': '192.168.2.10', 'port': 443},
                           'authelia:alice', ('change', 'settings'))
            self.assertEqual(ctx.exception.status, 403)

            # Now restrict site1 to ONLY allow exit2 (revoking exit1 after files was already attached!)
            p = plans.make(self.e.ctl, conn, 'node-permissions-set', {
                'node': 'site1', 'kind': 'site', 'mode': 'allowlist',
                'allowed_exits': ['exit2'], 'allowed_resources': ['files'],
            }, 'authelia:alice', ('settings',))
            self.assertIn('impact', p['changes'][0]['after'])
            plans.apply(self.e.ctl, conn, p['id'], 'authelia:alice', ('settings',))

            # Defense in depth: WireGuard link (exit1, site1) is dropped, exit1 has NO targets for files, site1 drops exit1 from targets.conf!
            net = edgenet.load(conn)
            lk = edgenet.links(conn)
            self.assertNotIn(('exit1', 'site1'), lk)
            f1 = edgeexits.exit_files(conn, net, lk, 'exit1')
            self.assertNotIn('upstream sfe_files', f1['http/files.conf'])
            tconf1 = edgesites.site_files(conn, net, lk, 'site1')
            self.assertNotIn('forward files', tconf1)
            self.assertIn('routing-permission', {f['code'] for f in edgeexits.findings(conn, 'files')})

            # Also tighten exit1 to empty allowlist -> exit1 serves NO rules (drops all requests to files!)
            _apply(self.e.ctl, conn, 'node-permissions-set', {
                'node': 'exit1', 'kind': 'exit', 'mode': 'allowlist', 'allowed_sites': [], 'allowed_resources': [],
            })
            f1_blocked = edgeexits.exit_files(conn, net, edgenet.links(conn), 'exit1')
            self.assertIn('default deny;', f1_blocked['http/files.conf'])
            self.assertNotIn('~^1 allow', f1_blocked['http/files.conf'])

    def test_role_permissions_and_api_endpoints(self):
        admin = self.e.browser('alice', 'admin')
        op = self.e.browser('bob', 'operator')
        viewer = self.e.browser('carol', 'viewer')

        with self.e.ctl.connect() as conn:
            _apply(self.e.ctl, conn, 'resource-add', {'name': 'docs', 'domain': 'docs.example.org'})

        # Viewer can read /api/policy but cannot plan anything
        r = viewer.get('/api/policy')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(PRODUCT.findall(r.get_data(as_text=True)), [])
        self.assertEqual(viewer.post('/api/plans', {'kind': 'pin-set', 'params': {'resource': 'docs', 'pin': '1234'}}).status_code, 403)

        # Operator CAN plan pin-set, CANNOT plan master/node rules, resource defaults, or node routing permissions
        self.assertEqual(op.post('/api/plans', {'kind': 'pin-set', 'params': {'resource': 'docs', 'pin': '1234'}}).status_code, 200)
        for kind, params in (
            ('policy-rules-set', {'scope': 'master', 'rules': [{'action': 'deny', 'match': {'country': ['KP']}}]}),
            ('resource-defaults-set', {'paranoia': 2}),
            ('node-permissions-set', {'node': 'exit1', 'kind': 'exit', 'mode': 'allowlist', 'allowed_sites': ['site1']}),
        ):
            self.assertEqual(op.post('/api/plans', {'kind': kind, 'params': params}).status_code, 403, kind)
            self.assertEqual(admin.post('/api/plans', {'kind': kind, 'params': params}).status_code, 200, kind)

        # /api/rules/docs returns pin metadata, policy_layers, and routing_blocks
        rr = admin.get('/api/rules/docs')
        self.assertEqual(rr.status_code, 200)
        body = rr.get_json()
        self.assertIn('pin', body)
        self.assertIn('policy_layers', body)
        self.assertIn('routing_blocks', body)

    def test_exit_check_validates_pinauth_json(self):
        from unittest import mock
        tmp = Path(tempfile.mkdtemp(prefix='exit-check-pin-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        files = edgeexit.sample_set()
        h = exitpin.hash_pin('90210')
        files[exitpin.FILE] = exitpin.config_text({'web': {'hash': h, 'ver': exitpin.pin_version(h), 'ttl': 3600, 'label': ''}})
        bundle = tmp / 'bundle'
        for rel, content in files.items():
            p = bundle / 'exit' / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        state = tmp / 'state'
        state.mkdir()
        env = {'STORAGEFORGE_EDGE_EXIT_RUN': str(tmp / 'run'), 'STORAGEFORGE_EDGE_EXIT_LOGS': str(tmp / 'logs')}
        # no nginx: the machine's own has no ModSecurity (the exit image's build runs its nginx -t on the sample set)
        tool = edgeexit._tool
        with mock.patch.dict('os.environ', env), mock.patch.object(edgeexit, '_tool', lambda n: None if n == 'nginx' else tool(n)):
            ok, said = edgeexit.check(bundle, state, firewall_rights=False)
            self.assertTrue(ok, said)
            self.assertIn('pin auth: 1 resource(s)', said)

            # Corrupted pinauth.json must fail exit.check()
            (bundle / 'exit' / exitpin.FILE).write_text('{"version": 1, "resources": {"web": {"hash": "not-a-hash"}}}')
            ok2, said2 = edgeexit.check(bundle, state, firewall_rights=False)
            self.assertFalse(ok2)
            self.assertIn('invalid PIN hash', said2)


ANYONE = {'action': 'allow', 'match': {'source': ['any']}}


def _group(*groups, **match):
    return {'action': 'require-group', 'groups': list(groups), 'match': {'source': ['any'], **match}}


class EveryLayerCounts(unittest.TestCase):
    """What the review of 2026-12-17 found: ways a request got past one of the layers, or past the PIN."""

    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)
        self.e.join('exit1', 'exit')

    def add(self, conn, name='app', protocol='https', **p):
        _apply(self.e.ctl, conn, 'resource-add', {'name': name, 'domain': f'{name}.example.org', 'protocol': protocol, **p})

    def test_a_master_group_and_a_service_group_are_both_required(self):
        res = {'name': 'app', 'domain': 'app.example.org', 'protocol': 'https', 'login': 'none', 'rules': [_group('admins', 'ops')],
               'policy_layers': [{'name': 'master', 'rules': [_group('staff')]}]}
        rules = cn.authelia_access_control([res])['rules']
        self.assertEqual([(r['policy'], r.get('subject')) for r in rules],
                         [('two_factor', [['group:staff', 'group:admins'], ['group:staff', 'group:ops']])])
        # a rule of the service that asks for no sign-in still asks for the master's
        rules = cn.authelia_access_control([{**res, 'rules': [*res['rules'], ANYONE]}])['rules']
        self.assertEqual(sorted(r['subject'] for r in rules), [[['group:staff']], [['group:staff', 'group:admins'], ['group:staff', 'group:ops']]])
        # any signed-in user for the service is still only the master's group
        rules = cn.authelia_access_control([{**res, 'login': 'authelia', 'rules': [ANYONE]}])['rules']
        self.assertEqual([r['subject'] for r in rules], [[['group:staff']]])

    def test_a_layer_names_one_set_of_users_or_groups(self):
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'different users or groups'):
            plans.make(self.e.ctl, conn, 'policy-rules-set', {'scope': 'master', 'rules': [_group('staff', path='/a'), _group('admins')]},
                       'authelia:alice', ('settings',))

    def test_a_master_sign_in_never_stands_in_for_the_pin(self):
        text = cn.rule_blocks('sfe_app', [ANYONE], {}, 'pin', policy_layers=[{'name': 'master', 'rules': [_group('staff')]}])
        combined = text[text.index('# combined'):].split('}\n')[0]
        patterns = [(re.compile(m[0]), m[1]) for m in re.findall(r'"~([^"]+)" (\w+);', combined)]
        got = lambda value: next((v for rx, v in patterns if rx.search(value)), 'deny')
        self.assertEqual({v: got(v) for v in ('login:pin', 'pass:pin', 'login:allow', 'pass:allow', 'pass:deny', 'deny:allow', 'login:login')},
                         {'login:pin': 'deny', 'pass:pin': 'pin', 'login:allow': 'login', 'pass:allow': 'allow', 'pass:deny': 'deny',
                          'deny:allow': 'deny', 'login:login': 'login'})
        with self.e.ctl.connect() as conn:
            self.add(conn, profile='pin', pin='4821')
            _apply(self.e.ctl, conn, 'policy-rules-set', {'scope': 'master', 'rules': [_group('staff')]})
            self.assertIn('pin-and-sign-in', [f['code'] for f in edgeexits.findings(conn, 'app')])

    def test_no_resource_name_can_take_over_a_layers_variable(self):
        layers = [{'name': 'master', 'rules': [{'action': 'deny', 'match': {'source': ['203.0.113.0/24']}}]}]
        made = lambda name: set(re.findall(r'(?m)^(?:map|geo) .*?(\$\w+) \{$', cn.rule_blocks(cn.var(name), [ANYONE], {}, policy_layers=layers)))
        for other in ('app-p0', 'app-res'):
            self.assertEqual(made('app') & made(other), set())
        text = cn.rule_blocks('sfe_app', [ANYONE], {}, policy_layers=layers)
        self.assertEqual(set(re.findall(r'\$\{?(sfe_\w+)', text)) - {x[1:] for x in made('app')}, set(), 'used and never defined')

    def test_a_default_pin_is_not_dropped_and_leaves_no_open_service(self):
        with self.e.ctl.connect() as conn:
            _apply(self.e.ctl, conn, 'resource-defaults-set', {'login': 'pin', 'rules': [ANYONE]})
            self.add(conn)
            self.assertEqual(edgeexits.resource_row(conn, 'app')['login'], 'pin')
            self.assertIn('no-pin', [f['code'] for f in edgeexits.findings(conn, 'app')])
            self.add(conn, 'ssh', 'tcp', port=2222)
            self.assertEqual(edgeexits.rules_of(conn, 'ssh'), [])
            # a deny by path does not fit TCP: the allow after it is not taken alone
            _apply(self.e.ctl, conn, 'resource-defaults-set', {'login': 'none', 'rules': [{'action': 'deny', 'match': {'path': '/admin'}}, ANYONE]})
            self.add(conn, 'db', 'tcp', port=5432)
            self.assertEqual(edgeexits.rules_of(conn, 'db'), [])
            _apply(self.e.ctl, conn, 'resource-defaults-set', {'login': 'none', 'rules': [ANYONE]})
            self.add(conn, 'game', 'udp', port=27015)
            self.assertEqual(len(edgeexits.rules_of(conn, 'game')), 1)

    def test_clearing_a_pin_says_who_gets_in_without_it(self):
        with self.e.ctl.connect() as conn:
            self.add(conn, profile='pin', pin='4821')
            p = plans.make(self.e.ctl, conn, 'pin-set', {'resource': 'app', 'clear': True}, 'authelia:alice', ('change',))
            self.assertIn('public to everyone', p['changes'][0]['after']['access without it'])

    def test_the_api_never_gives_a_pins_hash(self):
        with self.e.ctl.connect() as conn:
            self.add(conn, profile='pin', pin='4821')
            p = plans.make(self.e.ctl, conn, 'pin-set', {'resource': 'app', 'pin': '9999'}, 'authelia:alice', ('change',))
            self.assertIn('scrypt$', json.dumps(p))
            self.assertNotIn('scrypt$', json.dumps(plans.shown(p)))
        c = self.e.browser('victor', 'viewer')
        for path in ('/api/plans', '/api/plans?state=planned', f'/api/plans/{p["id"]}'):
            r = c.get(path)
            self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
            self.assertNotIn('scrypt$', r.get_data(as_text=True))

    def test_the_pin_page_opens_for_a_rule_by_path_and_stays_shut_for_a_denied_address(self):
        rules = [{'action': 'deny', 'match': {'source': ['203.0.113.0/24']}}, {'action': 'allow', 'match': {'source': ['any'], 'path': '/app', 'methods': ['GET']}}]
        kept, layers = cn.pin_page_rules(rules, 'pin', [{'name': 'master', 'rules': [{'action': 'deny', 'match': {'path': '/x'}}]}])
        self.assertEqual(kept, [rules[0], {'action': 'allow', 'match': {'source': ['any']}}])
        self.assertEqual(layers, [{'name': 'master', 'rules': []}])
        self.assertIsNone(cn.pin_page_rules([ANYONE], 'pin', []))

    def test_passing_on_to_another_exit_is_no_way_around_a_rule_or_a_permission(self):
        for n, k in (('exit2', 'exit'), ('site1', 'site')):
            self.e.join(n, k)
        block = [{'action': 'deny', 'match': {'source': ['203.0.113.0/24']}}]
        with self.e.ctl.connect() as conn:
            _apply(self.e.ctl, conn, 'site-add', {'name': 'site1', 'allowed': ['192.168.1.10:443']})
            _apply(self.e.ctl, conn, 'resource-add', {'name': 'app', 'protocol': 'https', 'audience': 'private'})
            _apply(self.e.ctl, conn, 'resource-exit', {'name': 'app', 'exits': [{'exit': 'exit2', 'role': 'active'}]})
            _apply(self.e.ctl, conn, 'target-add', {'resource': 'app', 'site': 'site1', 'address': '192.168.1.10', 'port': 443})
            _apply(self.e.ctl, conn, 'policy-rules-set', {'scope': 'exit:exit2', 'rules': block})
            made = lambda: edgeexits.model(conn, None, set(), 'app', 'exit1', relay=[{'exit': 'exit2', 'address': '10.99.0.2'}])
            self.assertEqual([x['name'] for x in made()['policy_layers']], ['exit:exit2'])
            self.assertEqual(len(made()['targets']), 1)
            _apply(self.e.ctl, conn, 'node-permissions-set', {'node': 'site1', 'kind': 'site', 'mode': 'allowlist', 'allowed_exits': ['exit2']})
            self.assertEqual(made()['targets'], [])

    def test_redirects_cookies_and_addresses(self):
        for bad in ('/\t/evil.example', '//evil.example', '/\\evil.example', '/a\x00', 'https://evil.example'):
            self.assertEqual(exitpin.safe_redirect(bad), '/', bad)
        self.assertEqual(exitpin.safe_redirect('/a%20b?x=1&y=2'), '/a%20b?x=1&y=2')
        self.assertEqual(exitpin.client_key('2001:db8:1:2:3::4'), exitpin.client_key('2001:db8:1:2:ffff::9'))
        self.assertNotEqual(exitpin.client_key('2001:db8:1:2::4'), exitpin.client_key('2001:db8:1:3::4'))
        self.assertEqual(exitpin.client_key('::ffff:198.51.100.7'), '198.51.100.7')

    def test_a_burst_of_guesses_is_held_to_the_limit_and_odd_cookies_do_no_harm(self):
        h = exitpin.hash_pin('4821')
        svc = exitpin.PinAuth(port=0, cfg=exitpin.parse(exitpin.config_text({'app': {'hash': h, 'ver': exitpin.pin_version(h), 'ttl': 3600, 'label': ''}})))
        port = svc.start()
        self.addCleanup(svc.close)
        host = 'app.example.org'
        base = {'X-Sfe-Resource': 'app', 'X-Forwarded-Host': host, 'X-Real-IP': '198.51.100.9'}
        good = exitpin.make_cookie_value(svc.key, 'app', host, exitpin.pin_version(h), int(time.time()) + 600)

        def ask(method, path, headers, body=None):
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=20)
            try:
                c.request(method, path, body=body, headers={**base, **headers})
                return c.getresponse().status
            finally:
                c.close()
        self.assertEqual(ask('GET', '/check', {'Cookie': 'prefs={"a":1}; sfe_pin_app=' + good}), 200)
        form = urllib.parse.urlencode({'pin': '0000', 'csrf': exitpin._csrf_token(svc.key, 'app', host, int(time.time() // exitpin.CSRF_BUCKET))})
        with concurrent.futures.ThreadPoolExecutor(20) as pool:
            got = list(pool.map(lambda _: ask('POST', '/form', {}, form), range(20)))
        self.assertEqual((got.count(401), got.count(429)), (4, 16))


if __name__ == '__main__':
    unittest.main()
