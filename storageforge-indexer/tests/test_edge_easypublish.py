"""A subdomain published in one plan (easypublish.py): what is worked out, what is said, that every step is checked as it is alone,
that all of it is applied or none, that making a plan changes nothing, and the form for it in a real browser."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import threading
import unittest
from unittest import mock

from storageforge_edge import easypublish, edgedns, edgeexits, edgelogin, edgesites, plans, resourceexits

from test_edge_domains_browser import PRODUCT, sync_playwright
from test_edge_sites import ALL, SiteCase

OPERATOR = frozenset({'view', 'change'})


class Case(SiteCase):
    def setUp(self):
        super().setUp()
        self.add_site()

    def domain(self, name='example.org', **kw):
        with self.e.ctl.connect() as conn:
            p = plans.make(self.e.ctl, conn, 'domain-add', {'name': name, 'kind': 'external', 'hosting': 'exits', 'exits': ['exit1', 'exit2'], **kw}, 'a', ALL)
            plans.apply(self.e.ctl, conn, p['id'], 'a', ALL)
            conn.execute('UPDATE edge_domains SET sync_error = NULL')        # no hidden primary here: as if it had been written

    def make(self, kind='service-publish', perms=ALL, **p):
        with self.e.ctl.connect() as conn:
            return plans.make(self.e.ctl, conn, kind, p, 'authelia:alice', perms)

    def publish(self, sub='photos', domain='example.org', target='192.168.1.20:8096', access='authenticated', **p):
        return self.plan('service-publish', subdomain=sub, domain=domain, target=target, access=access, **p)

    def row(self, name):
        with self.e.ctl.connect() as conn:
            return edgeexits.resource_row(conn, name), edgeexits.rules_of(conn, name), edgesites.targets(conn, resource=name)

    def dump(self):
        with self.e.ctl.connect() as conn:
            return [x for x in conn.iterdump() if 'edge_plans' not in x and 'edge_audit' not in x and 'sqlite_sequence' not in x]


class OnePlan(Case):
    def test_a_subdomain_and_an_address_are_enough(self):
        self.domain()
        done = self.publish()
        res, rules, targets = self.row('photos')
        self.assertEqual((res['domain'], res['protocol'], res['login'], res['audience']), ('photos.example.org', 'http', 'authelia', 'public'))
        self.assertEqual([(e['exit'], e['role']) for e in res['exits']], [('exit1', 'active'), ('exit2', 'active')])
        self.assertEqual([(t['site'], t['address'], t['port']) for t in targets], [('home', '192.168.1.20', 8096)])
        self.assertEqual([r['action'] for r in rules], ['allow'])
        with self.e.ctl.connect() as conn:
            self.assertIn('192.168.1.20:8096/tcp', edgesites.get(conn, 'home')['allowed'])
            self.assertEqual({x: edgelogin.portal_of(conn, x)['portal'] for x in ('exit1', 'exit2')},
                             {'exit1': 'auth.example.org', 'exit2': 'auth-exit2.example.org'})
            recs = {r['name']: r['values'] for r in edgedns.records(conn, 'example.org')}
        self.assertEqual(recs['photos'], ['198.51.100.9', '203.0.113.7'])
        self.assertIn('192.168.1.20', self.targets_conf('home'))
        self.assertEqual(sorted(done['published']['made']), ['exit1', 'exit2', 'home'], 'one bundle each')
        self.assertIn('DNS: photos.example.org is written in example.org for you', done['plan']['params']['says'])

    def test_making_it_changes_nothing(self):
        self.domain()
        before = self.dump()
        p = self.make(subdomain='photos', domain='example.org', target='192.168.1.20:8096', access='authenticated')
        self.assertEqual(self.dump(), before)
        self.assertEqual({c['object'] for c in p['changes'] if c['before'] is None and c['object'].startswith('resource')}, {'resource:photos'})
        with self.assertRaises(plans.PlanError):
            self.make(subdomain='photos', domain='example.org', target='192.168.1.20:8096', access='authenticated', exits=['nosuch'])
        self.assertEqual(self.dump(), before, 'nor when a later step is refused')
        with self.e.ctl.connect() as conn:
            self.assertTrue(self.e.ctl.verify_audit(conn)[0])

    def test_all_of_it_or_none(self):
        self.domain()
        p = self.make(subdomain='photos', domain='example.org', target='192.168.1.20:8096', access='public')
        before = self.dump()
        with self.e.ctl.connect() as conn, mock.patch.object(edgesites, 'free_listen_port', side_effect=edgesites.SiteError('no port left')):
            with self.assertRaisesRegex(plans.PlanError, 'no port left'):
                plans.apply(self.e.ctl, conn, p['id'], 'a', ALL)
        self.assertEqual(self.dump(), before)

    def test_a_change_in_between_makes_it_stale(self):
        self.domain()
        p = self.make(subdomain='photos', domain='example.org', target='192.168.1.20:8096', access='public')
        self.plan('site-allow', name='home', allowed=['192.168.1.10:443'])
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'stale'):
            plans.apply(self.e.ctl, conn, p['id'], 'a', ALL)

    def test_the_next_one_goes_where_the_last_one_on_the_domain_went(self):
        self.domain()
        self.publish(exits=[{'exit': 'exit2', 'role': 'active'}], access='groups', groups=['staff'])
        with self.e.ctl.connect() as conn:
            d = next(d for d in easypublish.options(self.e.ctl, conn, ALL)['domains'] if d['name'] == 'example.org')
        self.assertEqual((d['exits'], d['access'], d['groups']), (['exit2'], 'groups', ['staff']))
        self.publish('wiki', target='https://192.168.1.21')
        self.assertEqual(([e['exit'] for e in self.row('wiki')[0]['exits']], self.row('wiki')[0]['protocol'], self.row('wiki')[2][0]['port']),
                         (['exit2'], 'https', 443))

    def test_on_the_vpn_only(self):
        self.domain('home.example.org', kind='internal', hosting='internal', exits=None)
        p = self.publish('wiki', 'home.example.org', access='devices')
        res, rules, _ = self.row('wiki')
        self.assertEqual((res['audience'], res['login'], rules[0]['match']), ('private', 'none', {'source': ['any']}))
        self.assertEqual(p['plan']['params']['url'], 'https://wiki.home.example.org')
        self.publish('nas', 'edge.internal', access='people', people='alex, sam')
        self.assertEqual(self.row('nas')[1][0]['match'], {'user': ['alex', 'sam']})
        self.refused('service-publish', 'who gets in is one of devices', subdomain='x', domain='edge.internal', target='192.168.1.20:80', access='public')

    def test_nothing_is_open_unless_asked(self):
        self.publish('quiet', access='default')
        self.assertEqual(self.row('quiet')[1], [])
        with self.e.ctl.connect() as conn:
            for d in easypublish.options(self.e.ctl, conn, ALL)['domains']:
                self.assertNotEqual(d['access'], 'public')
        self.publish('open', access='public')
        with self.e.ctl.connect() as conn:
            self.assertIsNone(easypublish._usual_access(conn, 'example.org'), 'an open one is never the default for the next')

    def test_tcp_and_addresses(self):
        self.publish('ssh', target='tcp://192.168.1.22:2222', access='networks', networks='203.0.113.0/24')
        res, rules, targets = self.row('ssh')
        self.assertEqual((res['protocol'], res['port'], targets[0]['port'], rules[0]['match']), ('tcp', 2222, 2222, {'source': ['203.0.113.0/24']}))
        self.refused('service-publish', 'no sign-in or PIN', subdomain='x', domain='example.org', target='tcp://192.168.1.22:2223', access='authenticated')
        self.refused('service-publish', 'which addresses', subdomain='x', domain='example.org', target='tcp://192.168.1.22:2223', access='networks', networks='any')

    def test_where_it_runs(self):
        self.assertEqual(easypublish.parse_where('192.168.1.5:8006'), ('192.168.1.5', 8006, 'https'))
        self.assertEqual(easypublish.parse_where('http://192.168.1.5:8443/'), ('192.168.1.5', 8443, 'http'))
        self.assertEqual(easypublish.parse_where('[fd00::5]:80'), ('fd00::5', 80, 'http'))
        self.assertEqual(easypublish.parse_where('192.168.1.5:9000', 'https')[2], 'https')
        for bad, why in (('nas.lan:80', 'not an IP address'), ('192.168.1.5', 'which port'), ('http://192.168.1.5/admin', 'no path'), ('', 'address and a port')):
            with self.assertRaisesRegex(plans.PlanError, why):
                easypublish.parse_where(bad)
        self.refused('service-publish', 'target|address|loopback', subdomain='x', domain='example.org', target='127.0.0.1:80', access='public')

    def test_the_site_is_found_by_the_address_or_asked_for(self):
        self.add_site('office', ('10.5.0.10:443',))
        self.publish('a', target='10.5.0.77:80', access='public')
        self.assertEqual(self.row('a')[2][0]['site'], 'office')
        self.refused('service-publish', 'which site is 172.16.0.9 on', subdomain='b', domain='example.org', target='172.16.0.9:80', access='public')
        self.publish('b', target='172.16.0.9:80', access='public', site='home')
        self.assertEqual(self.row('b')[2][0]['site'], 'home')

    def test_a_domain_kept_elsewhere_says_which_record_to_add(self):
        p = self.make(subdomain='photos', domain='example.net', target='192.168.1.20:80', access='public')
        self.assertTrue(any('photos.example.net A 203.0.113.7' in w for w in p['params']['warn']))
        self.assertFalse(any(x.startswith('DNS:') for x in p['params']['says']))

    def test_dns_that_is_failing_or_overridden_is_said(self):
        self.domain()
        self.plan_records('photos', '192.0.2.9')
        p = self.make(subdomain='photos', domain='example.org', target='192.168.1.20:80', access='public')
        self.assertTrue(any('record of yours' in w for w in p['params']['warn']), p['params']['warn'])
        with self.e.ctl.connect() as conn:
            conn.execute("UPDATE edge_domains SET sync_error = 'down'")
        p = self.make(subdomain='other', domain='example.org', target='192.168.1.20:80', access='public')
        self.assertTrue(any('could not be written' in w for w in p['params']['warn']))
        self.assertFalse(any(x.startswith('DNS:') for x in p['params']['says']))

    def plan_records(self, name, value):
        self.plan('records-set', zone='example.org', set=[{'name': name, 'type': 'A', 'ttl': 300, 'values': [value]}])
        with self.e.ctl.connect() as conn:
            conn.execute('UPDATE edge_domains SET sync_error = NULL')

    def test_an_operator_needs_an_admin_for_the_first_sign_in_only(self):
        ask = {'subdomain': 'photos', 'domain': 'example.org', 'target': '192.168.1.20:80', 'access': 'authenticated'}
        with self.assertRaisesRegex(plans.PlanError, 'an admin sets it up once'):
            self.make(perms=OPERATOR, **ask)
        with self.assertRaisesRegex(plans.PlanError, 'login-set'):
            self.make(perms=OPERATOR, **ask, exits=['exit1'])
        p = self.make(**ask)                       # an admin's plan sets the portal: an operator may not apply that either
        with self.e.ctl.connect() as conn, self.assertRaisesRegex(plans.PlanError, 'may not apply login-set'):
            plans.apply(self.e.ctl, conn, p['id'], 'b', OPERATOR)
        self.plan('login-set', exit='exit1', portal='auth.example.org')
        p = self.make(perms=OPERATOR, **ask)
        with self.e.ctl.connect() as conn:
            plans.apply(self.e.ctl, conn, p['id'], 'b', OPERATOR)
        self.assertEqual([e['exit'] for e in self.row('photos')[0]['exits']], ['exit1'], 'only the exit that can sign people in')

    def test_node_permissions_hold(self):
        with mock.patch('storageforge_edge.edgepolicy.exit_may_route_site', side_effect=lambda c, x, s, r=None: (x != 'exit1', 'exit1 may not')):
            self.publish(access='public')
            self.refused('service-publish', 'exit1 may not', subdomain='b', domain='example.org', target='192.168.1.20:80', access='public', exits=['exit1'])
        self.assertEqual([e['exit'] for e in self.row('photos')[0]['exits']], ['exit2'])

    def test_a_pins_hash_never_leaves_in_an_answer(self):
        b = self.e.browser('alice', 'admin')
        new = b.post('/api/plans', {'kind': 'service-publish', 'params': {'subdomain': 'p', 'domain': 'example.org', 'target': '192.168.1.20:80',
                                                                         'access': 'pin', 'pin': '482910'}})
        self.assertEqual(new.status_code, 200, new.get_data(as_text=True))
        done = b.post(f'/api/plans/{new.get_json()["id"]}/apply', {'method': 'totp', 'code': '123456'})
        self.assertEqual(done.status_code, 200)
        for text in (new, done, b.get('/api/plans')):
            for word in ('pin_hash', 'scrypt', '482910'):
                self.assertNotIn(word, text.get_data(as_text=True))
        self.assertTrue(self.row('p')[0]['pin_configured'])

    def test_a_target_is_moved_in_one_plan_and_a_half_made_resource_finished(self):
        self.publish(access='public')
        p = self.plan('service-target', resource='photos', target='https://192.168.1.30:8443')
        self.assertEqual(p['plan']['result']['steps'], ['resource-change', 'site-allow', 'target-add', 'target-remove'])
        res, _, targets = self.row('photos')
        self.assertEqual((res['protocol'], [(t['address'], t['port']) for t in targets]), ('https', [('192.168.1.30', 8443)]))
        self.refused('service-target', 'changes nothing', resource='photos', target='192.168.1.30:8443')
        self.plan('service-target', resource='files', target='192.168.1.10:443')       # made by setUp with no exit and no target
        with self.e.ctl.connect() as conn:
            self.assertEqual(resourceexits.names_of(conn, 'files'), ['exit1', 'exit2'])
        self.plan('target-add', resource='files', site='home', address='192.168.1.30', port=8443)
        self.refused('service-target', 'balanced over 2', resource='files', target='192.168.1.40:443')


@unittest.skipUnless(sync_playwright, 'needs playwright (CI has it)')
class TheForm(Case):
    def setUp(self):
        super().setUp()
        self.domain()
        self.domain('home.example.org', kind='internal', hosting='internal', exits=None)
        from werkzeug.serving import make_server

        def app(environ, start_response):
            environ.update({'HTTP_REMOTE_USER': 'alice', 'HTTP_REMOTE_GROUPS': 'edge-admins', 'HTTP_REMOTE_NAME': 'Alice',
                            'HTTP_REMOTE_EMAIL': 'alice@example.net', 'HTTP_COOKIE': 'edge_session=good-session', 'wsgi.url_scheme': 'https'})
            return self.e.app(environ, start_response)
        http = make_server('127.0.0.1', 0, app, threaded=True)
        threading.Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.shutdown)
        self.base = f'http://127.0.0.1:{http.server_port}'
        pw = sync_playwright().start()
        self.addCleanup(pw.stop)
        browser = pw.chromium.launch()
        self.addCleanup(browser.close)
        self.page, self.errors = browser.new_page(), []
        self.page.on('pageerror', lambda e: self.errors.append(e.stack or str(e)))

    def test_two_fields_one_review_one_code(self):
        page = self.page
        page.goto(self.base + '/#tab=domains')
        page.click('#domains tr:has-text("ns1.example.org") button:has-text("Add subdomain"), #domains tr:has-text("the exits (nameservers)") button:has-text("Add subdomain")')
        page.wait_for_selector('#editor[open]')
        self.assertEqual(page.input_value('#publishform select[name=domain]'), 'example.org')
        self.assertEqual(page.input_value('#publishform select[name=access]'), 'authenticated')
        page.fill('#publishform input[name=subdomain]', 'photos')
        page.fill('#publishform input[name=target]', '192.168.1.20:8096')
        self.assertIn('exit1 and exit2 to home', page.inner_text('#pubauto'))
        page.click('#publishform button.pri')
        page.wait_for_selector('#review[open]')
        self.assertIn('https://photos.example.org opens http://192.168.1.20:8096', page.inner_text('#says'))
        self.assertFalse(page.is_visible('#diff'), 'the exact changes are folded')
        page.click('#exact summary')
        self.assertIn('resource:photos', page.inner_text('#diff'))
        page.fill('#applycode', '123456')
        page.click('#applyform button[type=submit]')
        page.wait_for_selector('#applymsg a[href="https://photos.example.org"]')
        page.click('#reviewclose')
        page.wait_for_selector('#resources tr:has-text("192.168.1.20:8096")')
        self.assertEqual(PRODUCT.findall(page.content()), [])
        self.assertEqual(self.errors, [])

    def test_the_fields_follow_the_choice(self):
        page = self.page
        page.goto(self.base + '/#tab=resources')
        page.click('#tab-resources [data-publish]')
        page.wait_for_selector('#editor[open]')
        page.select_option('#publishform select[name=access]', 'groups')
        self.assertTrue(page.is_visible('#publishform input[name=groups]'))
        page.select_option('#publishform select[name=domain]', 'home.example.org')
        self.assertEqual(page.input_value('#publishform select[name=access]'), 'devices')
        self.assertFalse(page.is_visible('#publishform input[name=groups]'))
        page.select_option('#publishform select[name=domain]', 'example.org')
        page.fill('#publishform input[name=target]', 'tcp://192.168.1.22:2222')
        self.assertEqual(json.loads(page.evaluate("JSON.stringify([...document.querySelectorAll('#publishform select[name=access] option')].map(o => o.value))")),
                         ['networks', 'public', 'default'])
        self.assertTrue(page.is_visible('#publishform input[name=networks]'))
        page.click('#pubmore summary')
        page.uncheck('#pubexits input[value=exit2]')
        self.assertIn('through exit1 to home', page.inner_text('#pubauto'))
        page.fill('#publishform input[name=subdomain]', 'ssh')
        page.fill('#publishform input[name=networks]', '203.0.113.0/24')
        page.click('#publishform button.pri')
        page.wait_for_selector('#review[open]')
        self.assertIn('Served from exit1', page.inner_text('#says'))
        self.assertNotIn('exit2', page.inner_text('#says'))
        self.assertEqual(self.errors, [])


if __name__ == '__main__':
    unittest.main()
