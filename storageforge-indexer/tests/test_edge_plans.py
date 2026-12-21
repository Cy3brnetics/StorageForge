"""Plans on the edge controller: made, reviewed as a diff, applied once against the state they were made from, each step audited,
and what is shown once never kept."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import unittest

from storageforge_edge import brand, plans

from edgefake import Edge

ALL = ('view', 'audit', 'change', 'settings')


class Plans(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)

    def make(self, kind, params, perms=ALL, now=None):
        with self.e.ctl.connect() as conn:
            return plans.make(self.e.ctl, conn, kind, params, 'authelia:alice', perms, now)

    def apply(self, plan, perms=ALL, now=None):
        with self.e.ctl.connect() as conn:
            return plans.apply(self.e.ctl, conn, plan['id'], 'authelia:alice', perms, now, reconfirm='authelia-totp')

    def test_a_token_plan_shows_the_token_once_and_keeps_only_its_hash(self):
        p = self.make('token-new', {'name': 'exit1', 'kind': 'exit'})
        self.assertEqual(p['changes'][0]['before'], None)
        self.assertIn('shown once', p['changes'][0]['after']['enrolment token'])
        done = self.apply(p)
        token = done['shown_once']['token']
        with self.e.ctl.connect() as conn:
            dump = '\n'.join(conn.iterdump())
        self.assertNotIn(token, dump)
        self.assertNotIn(token.split('.')[1], dump)
        self.assertEqual(done['plan']['state'], 'applied')
        self.assertEqual([a for a in self.e.audit() if a[1] in ('plan-new', 'plan-apply', 'token-new')],
                         [('authelia:alice', 'plan-new', 'ok'), ('authelia:alice', 'token-new', 'ok'), ('authelia:alice', 'plan-apply', 'ok')])
        with self.assertRaises(plans.PlanError) as cm:
            self.apply(p)
        self.assertEqual(cm.exception.status, 409, 'a plan is applied once')

    def test_a_new_resource_is_deny_by_default_and_its_waf_blocks(self):
        p = self.make('resource-add', {'name': 'files', 'domain': 'Files.Example.org.'})
        after = p['changes'][0]['after']
        self.assertEqual((after['domain'], after['waf'], after['access']), ('files.example.org', 'block', plans.NOBODY))
        self.apply(p)
        tcp = self.make('resource-add', {'name': 'ssh', 'domain': 'ssh.example.org', 'protocol': 'tcp', 'port': 2222})
        self.assertEqual(tcp['changes'][0]['after']['waf'], 'none (not HTTP)')
        for bad in ({'waf_mode': 'detect'}, {'waf_mode': 'detect', 'detect_days': 15}, {'waf_mode': 'off'}, {'login': 'basic'}):
            with self.assertRaises(plans.PlanError, msg=bad):
                self.make('resource-change', {'name': 'files', **bad})
        p = self.make('resource-change', {'name': 'files', 'waf_mode': 'detect', 'detect_days': 14})
        self.assertIn('detect until', p['changes'][0]['after'])

    def test_a_resources_protocol_is_what_its_exit_speaks_to_its_targets_and_changes_within_its_kind(self):
        p = self.make('resource-add', {'name': 'files', 'domain': 'files.example.org', 'protocol': 'http'})
        self.assertIn('the exit speaks http to its targets', p['summary'])
        self.assertNotIn('http://', p['summary'], 'not read as the address visitors use')
        self.apply(p)
        p = self.make('resource-change', {'name': 'files', 'protocol': 'https'})
        self.assertEqual(p['params'], {'name': 'files', 'protocol': 'https'})
        self.assertEqual(p['changes'][0]['after']['protocol'], 'https')
        self.assertEqual(p['changes'][0]['after']['waf'], 'block', 'the rest of the resource is as it was')
        self.apply(p)
        with self.e.ctl.connect() as conn:
            self.assertEqual(plans.current(conn, 'resource:files')['protocol'], 'https')
        self.assertIn(('authelia:alice', 'resource-change', 'ok'), self.e.audit())
        for protocol, why in (('tcp', 'Remove it and add it again as tcp'), ('udp', 'Remove it and add it again as udp'),
                              ('ftp', 'one of http, https, tcp, udp'), ('https', 'changes nothing')):
            with self.assertRaisesRegex(plans.PlanError, why, msg=protocol):
                self.make('resource-change', {'name': 'files', 'protocol': protocol})
        self.apply(self.make('resource-add', {'name': 'game', 'domain': 'game.example.org', 'protocol': 'udp', 'port': 27015}))
        p = self.make('resource-change', {'name': 'game', 'protocol': 'tcp'})
        self.assertEqual((p['changes'][0]['after']['protocol'], p['changes'][0]['after']['port']), ('tcp', 27015))
        self.apply(p)
        with self.assertRaisesRegex(plans.PlanError, 'Remove it and add it again as http'):
            self.make('resource-change', {'name': 'game', 'protocol': 'http'})
        self.apply(self.make('resource-add', {'name': 'dot', 'domain': 'dot.example.org', 'protocol': 'udp', 'port': 853}))
        with self.assertRaisesRegex(plans.PlanError, 'DNS over TLS'):
            self.make('resource-change', {'name': 'dot', 'protocol': 'tcp'})

    def test_a_plan_is_stale_once_what_it_changes_has_changed_or_after_a_day(self):
        self.apply(self.make('resource-add', {'name': 'files', 'domain': 'files.example.org'}))
        first = self.make('resource-change', {'name': 'files', 'login': 'authelia'})
        second = self.make('resource-change', {'name': 'files', 'waf_mode': 'detect', 'detect_days': 3})
        self.apply(first)
        with self.assertRaises(plans.PlanError) as cm:
            self.apply(second)
        self.assertIn('stale', str(cm.exception))
        with self.e.ctl.connect() as conn:
            self.assertEqual(plans.get(conn, second['id'])['state'], 'stale')
        old = self.make('resource-remove', {'name': 'files'}, now=1_000_000)
        with self.assertRaises(plans.PlanError):
            self.apply(old, now=1_000_000 + plans.GOOD_FOR + 1)
        self.assertIn(('authelia:alice', 'plan-apply', 'refused'), self.e.audit())

    def test_who_may_plan_what(self):
        with self.assertRaises(plans.PlanError) as cm:
            self.make('token-new', {'name': 'exit1', 'kind': 'exit'}, perms=('view',))
        self.assertEqual(cm.exception.status, 403)
        with self.assertRaises(plans.PlanError):
            self.make('brand-change', {'display_name': 'Acme'}, perms=('view', 'audit', 'change'))
        p = self.make('token-new', {'name': 'exit1', 'kind': 'exit'})
        with self.assertRaises(plans.PlanError):
            self.apply(p, perms=('view',))
        for kind in ('user-add', 'user-role', 'nonsense'):
            with self.assertRaises(plans.PlanError, msg=kind):
                self.make(kind, {'username': 'bob', 'role': 'admin'})

    def test_the_brand_is_planned_and_reaches_the_sign_in_portal(self):
        logo = brand.transparent_png(4)
        p = self.make('brand-change', {'display_name': 'Acme Edge', 'logo': base64.b64encode(logo).decode()})
        self.assertEqual(p['changes'][0]['before']['display name'], '(none: no name is shown)')
        self.assertEqual(p['changes'][0]['after']['display name'], 'Acme Edge')
        self.apply(p)
        with self.e.ctl.connect() as conn:
            self.assertEqual(brand.public(conn), {'display_name': 'Acme Edge', 'logo': True, 'favicon': False})
        self.assertEqual((self.e.ctl.authelia_dir / 'assets' / 'logo.png').read_bytes(), logo)
        self.assertIn('issuer: Acme Edge', (self.e.ctl.authelia_dir / 'configuration.yml').read_text())
        with self.assertRaises(plans.PlanError):
            self.make('brand-change', {'logo': base64.b64encode(b'GIF89a').decode()})
        with self.assertRaises(plans.PlanError):
            self.make('brand-change', {'display_name': 'Acme Edge'})       # changes nothing

    def test_through_the_page_a_plan_needs_the_re_confirm(self):
        b = self.e.browser('alice', 'admin')
        p = b.post('/api/plans', {'kind': 'brand-change', 'params': {'display_name': 'Acme'}}).get_json()
        self.assertEqual(b.post(f'/api/plans/{p["id"]}/discard', {}).get_json()['state'], 'discarded')
        self.assertEqual(b.post(f'/api/plans/{p["id"]}/apply', {'method': 'totp', 'code': '123456'}).status_code, 409)
        with self.e.ctl.connect() as conn:
            detail = json.loads(conn.execute("SELECT detail_json FROM edge_audit WHERE action = 'plan-discard'").fetchone()[0])
        self.assertEqual(detail, {'kind': 'brand-change'})


if __name__ == '__main__':
    unittest.main()
