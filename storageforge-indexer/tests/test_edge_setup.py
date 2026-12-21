"""The edge wizard's setup, beyond its plans: the public address each exit is reached at (picked among its host's, or its Proxmox VE
host's, checked, and the same everywhere the plans name it), every public address and what it is used for; whether this controller
needs to say which host it runs on, answered from the same rule the save uses; the first admin of the edge controller's sign-in
service (its password into the vault only, made by the edge-controller step once, on stdin, against a stand-in docker); and the
Finish setup checklist and its routes. Nothing here runs install.sh, docker, SSH or a firewall on this machine, or reaches the
internet."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import re
import shutil
import unittest
from unittest import mock

import test_edge_deploy as td
import test_edge_ui_bind as tb
try:
    from signin import sign_in
except ImportError:      # run as tests.test_x from the project folder
    from tests.signin import sign_in
from storageforge_index import alerts, changes, edgeconnection as ec, edgedeploy as ed, edgesetup, secretstore, server, steps_edgectl, users, vault

PRODUCT = re.compile(r'storage\s*-?\s*forge|sf\s*-?\s*edge|sf\s*-?\s*proxy|sfedge', re.I)
PW = 'a long enough password'
ADMIN_PW = 'correct horse battery staple 9'
MULTI = ('81.169.145.20', '81.169.145.21')
PVE2 = ('85.214.1.10', '85.214.1.11')
V6 = '2a01:238:4200::7'
SETUP_HOSTS = {
    # an exit with two public IPv4 addresses and an IPv6 one; a Proxmox VE host with two, and a second guest behind the first one
    'multi': ('Debian GNU/Linux 13 (trixie)', [td.nic('eth0', *MULTI, V6)], [], True, False),
    'pve2': ('Debian GNU/Linux 13 (trixie)', [td.nic('vmbr0', *PVE2, kind='bridge'), td.nic('vmbr1', '10.10.20.1', kind='bridge')], [], False, True),
    'guest2': ('Debian GNU/Linux 13 (trixie)', [td.nic('eth0', '10.10.10.21')], [], True, False),
}


class Case(td.Base):
    def setUp(self):
        p = mock.patch.dict(td.HOSTS, {**tb.MORE_HOSTS, **SETUP_HOSTS})
        p.start()
        self.addCleanup(p.stop)
        super().setUp()

    def made(self, **over):
        return ed.plan_tasks(self.conn, self.answers(**over))

    def refused(self, why, **over):
        with self.assertRaises(ed.DeployError, msg=over) as cm:
            self.made(**over)
        self.assertIn(why, str(cm.exception))
        return str(cm.exception)


class Addresses(Case):
    def test_each_exit_lists_its_public_addresses_and_the_panel_says_what_each_is_for(self):
        c = ed.candidates(self.conn)
        multi = next(x for x in c['exits'] if x['host'] == 'multi')
        self.assertEqual((multi['public'], multi['public6'], multi['ok']), (list(MULTI), [V6], True))
        self.assertEqual(next(p for p in c['proxmox'] if p['host'] == 'pve2')['public'], list(PVE2))
        by = {(a['host'], a['address']): a for a in c['addresses']}
        self.assertEqual(by[('multi', MULTI[0])]['state'], 'free')
        self.assertEqual((by[('multi', V6)]['state'], by[('multi', V6)]['version']), ('ipv6', 6))
        self.assertEqual(by[('pve', td.PVE_PUBLIC)]['state'], 'free')
        self.assertIn('Proxmox VE', by[('pve', td.PVE_PUBLIC)]['text'])
        self.assertEqual(by[('web', '81.169.145.9')]['state'], 'unusable')
        self.assertIn('tcp/443 is in use', by[('web', '81.169.145.9')]['text'])
        self.assertNotIn('nas', {a['host'] for a in c['addresses']}, 'a host with no public address has none to list')
        # once saved, an address is used by its exit; one behind a Proxmox VE host by the exit in its guest
        ed.stage(self.conn, self.answers(exits=[{'host': 'exit1'}, {'host': 'multi', 'address': MULTI[1]},
                                                {'host': 'guest1', 'via': {'pve': 'pve2', 'iface': 'vmbr0', 'public': PVE2[1]}}],
                                         sites=[], resource=None), 'gabe', db=self.db)
        by = {(a['host'], a['address']): a for a in ed.candidates(self.conn)['addresses']}
        self.assertEqual((by[('multi', MULTI[1])]['state'], by[('multi', MULTI[1])]['exit']), ('used', 'multi'))
        self.assertEqual(by[('multi', MULTI[0])]['state'], 'free')
        self.assertEqual((by[('pve2', PVE2[1])]['state'], by[('pve2', PVE2[1])]['exit']), ('used', 'guest1'))
        self.assertIn('in a guest (guest1)', by[('pve2', PVE2[1])]['text'])
        self.assertEqual(by[('exit1', td.PUBLIC)]['state'], 'used')
        self.assertEqual(PRODUCT.findall(json.dumps(ed.candidates(self.conn)['addresses'])), [])

    def test_the_chosen_address_is_the_one_every_plan_names(self):
        made = self.made(controller={'host': 'multi', 'domain': 'edge.example.net', 'port': 8470, 'main_host': 'nas'},
                         exits=[{'host': 'multi', 'address': MULTI[1]}, {'host': 'exit2'}], sites=[], resource=None,
                         domains=[{'name': 'example.org', 'kind': 'external', 'hosting': 'exits', 'exits': ['multi', 'exit2']}])
        ctl = next(t['params'] for t in made['tasks'] if t['type'] == 'edge-controller')
        self.assertEqual(ctl['nodes'], f'multi:exit:{MULTI[1]}', 'the exit beside the controller gets its token for that address')
        conf = next(t['params'] for t in made['tasks'] if t['type'] == 'edge-configure')
        self.assertIn(f'multi={MULTI[1]}', conf['endpoints'].split())
        self.assertIn(f'ns1.example.org = {MULTI[1]}', ' '.join(made['notes']))
        self.assertEqual([e['address'] for e in made['answers']['exits']], [MULTI[1], '81.169.145.8'])
        # an exit enrolled from this controller: its token names the address too
        made = self.made(exits=[{'host': 'exit1'}, {'host': 'multi', 'address': MULTI[1]}], sites=[], resource=None)
        enrol = {t['params']['node']: t['params'] for t in made['tasks'] if t['type'] == 'edge-enrol'}
        self.assertEqual(enrol['multi']['endpoint'], MULTI[1])

    def test_answers_saved_before_the_choice_take_the_first_address(self):
        made = self.made(exits=[{'host': 'exit1'}, {'host': 'multi'}], sites=[], resource=None)
        self.assertEqual(next(e for e in made['answers']['exits'] if e['host'] == 'multi')['address'], MULTI[0])
        made = self.made(exits=[{'host': 'exit1'}, {'host': 'multi', 'address': ''}], sites=[], resource=None)
        self.assertEqual(next(e for e in made['answers']['exits'] if e['host'] == 'multi')['address'], MULTI[0])

    def test_a_proxmox_exit_uses_the_address_picked_on_its_host(self):
        made = self.made(controller={'host': 'exit1', 'domain': 'edge.example.net', 'port': 8470, 'main_host': 'nas'},
                         exits=[{'host': 'exit1'}, {'host': 'guest1', 'via': {'pve': 'pve2', 'iface': 'vmbr0', 'public': PVE2[1]}}],
                         sites=[], resource=None)
        dnat = next(t['params'] for t in made['tasks'] if t['type'] == 'edge-dnat')
        self.assertEqual(dnat['public'], PVE2[1])
        self.assertIn(f'guest1={PVE2[1]}', next(t['params'] for t in made['tasks'] if t['type'] == 'edge-configure')['endpoints'].split())
        self.assertEqual(next(t['params'] for t in made['tasks'] if t['type'] == 'edge-enrol')['endpoint'], PVE2[1])
        # none picked: its host's first, as before
        made = self.made(exits=[{'host': 'exit1'}, {'host': 'guest1', 'via': {'pve': 'pve2', 'iface': 'vmbr0'}}], sites=[], resource=None)
        self.assertEqual(next(t['params'] for t in made['tasks'] if t['type'] == 'edge-dnat')['public'], PVE2[0])

    def test_an_address_the_host_does_not_have_is_refused_with_the_ones_it_has(self):
        why = self.refused('multi has no public address 81.169.145.99', exits=[{'host': 'multi', 'address': '81.169.145.99'}], sites=[], resource=None)
        self.assertIn(f'pick one of {MULTI[0]}, {MULTI[1]}', why)
        self.refused('is an IPv6 address', exits=[{'host': 'multi', 'address': V6}], sites=[], resource=None)
        self.refused('is not an IP address', exits=[{'host': 'multi', 'address': 'example.org'}], sites=[], resource=None)
        self.refused(f'exit1 has no public address {MULTI[0]}', exits=[{'host': 'exit1', 'address': MULTI[0]}], sites=[], resource=None)
        why = self.refused(f'pve2 has no public address {td.PVE_PUBLIC}',
                           exits=[{'host': 'guest1', 'via': {'pve': 'pve2', 'iface': 'vmbr0', 'public': td.PVE_PUBLIC}}], sites=[], resource=None)
        self.assertIn(PVE2[0], why)
        # two guests behind one public address: one forward set per host, and DNS would hand one address out for two exits
        self.refused('would both use', exits=[{'host': 'guest1', 'via': {'pve': 'pve', 'iface': 'vmbr0'}},
                                              {'host': 'guest2', 'via': {'pve': 'pve', 'iface': 'vmbr0'}}], sites=[], resource=None)


class MainHost(Case):
    def test_the_placement_step_knows_when_this_controllers_host_is_needed_and_which_ones_work(self):
        cand = {c['host']: c for c in ed.candidates(self.conn)['controller']}
        exit1 = cand['exit1']
        self.assertTrue(exit1['needs_main_host'], 'a host with no LAN address publishes on 127.0.0.1: reached over the edge network')
        self.assertIn('say which host this controller runs on', exit1['way_in']['']['error'])
        self.assertEqual(exit1['way_in']['nas'], {'path': 'edge', 'error': None})
        self.assertIn('publish the page on that host', exit1['way_in']['exit1']['error'])
        home = cand['homeexit']
        self.assertFalse(home['needs_main_host'])
        self.assertEqual((home['way_in']['']['path'], home['way_in']['ctlbox']['path']), ('direct', 'direct'))
        self.assertEqual(home['way_in']['exit1'], {'path': 'edge', 'error': None}, 'exit1 is not on its LAN: over the edge network')
        self.assertEqual(home['networks'], ['192.168.1.20/24'])

    def test_it_says_what_the_save_says(self):
        cand = {c['host']: c for c in ed.candidates(self.conn)['controller']}
        for host, main in (('exit1', ''), ('exit1', 'nas'), ('exit1', 'exit1'), ('homeexit', ''), ('homeexit', 'ctlbox'), ('homeexit', 'exit1')):
            w = cand[host]['way_in'][main]
            ctl = {'host': host, 'domain': 'edge.example.net', 'port': 8470, 'main_host': main}
            try:
                got = ed.plan_tasks(self.conn, self.answers(controller=ctl, exits=[{'host': host}], sites=[], resource=None))
            except ed.DeployError as exc:
                self.assertEqual(str(exc), w['error'], (host, main))
                continue
            self.assertIsNone(w['error'], (host, main))
            self.assertEqual(got['answers']['controller']['admin'], w['path'], (host, main))


    def test_a_host_that_cannot_be_an_exit_is_not_sent_to_the_exits_step(self):
        # web: public addresses only, and 443 in use: no exit can run there, so there is no way in over the edge network either
        web = next(c for c in ed.candidates(self.conn)['controller'] if c['host'] == 'web')
        self.assertEqual((web['local_exit'], web['needs_main_host']), (False, False))
        for main in ('', 'nas'):
            self.assertIn('no exit runs there', web['way_in'][main]['error'])
            ctl = {'host': 'web', 'domain': 'edge.example.net', 'port': 8470, 'main_host': main}
            with self.assertRaises(ed.DeployError) as cm:
                ed.plan_tasks(self.conn, self.answers(controller=ctl, exits=[{'host': 'exit1'}], sites=[], resource=None))
            self.assertEqual(str(cm.exception), web['way_in'][main]['error'], main)


class FirstAdmin(Case):
    def fa(self, **over):
        return {'name': 'alice', 'email': 'alice@example.org', 'password': ADMIN_PW, **over}

    def ctl(self, **fa):
        return {'host': 'exit1', 'domain': 'edge.example.net', 'port': 8470, 'main_host': 'nas', 'first_admin': self.fa(**fa)}

    def staged(self, **fa):
        ec.ensure_key(self.db, self.conn)
        return ed.stage(self.conn, self.answers(controller=self.ctl(**fa)), 'gabe', db=self.db)

    def ctl_task(self, got):
        first = changes.get_plan(self.conn, got['plans'][0]['id'])
        return first, next(t for t in first['tasks'] if t['type'] == 'edge-controller')

    def test_its_answers_are_checked_and_no_error_holds_the_password(self):
        for fa, why in (({'name': 'Al ice'}, 'lower-case letters'), ({'name': '-alice'}, 'lower-case letters'),
                        ({'email': 'not an address'}, 'such as alice@example.org'), ({'password': 'short'}, '12 to 1024 characters'),
                        ({'password': 'x' * 1025}, '12 to 1024 characters'), ({'password': ADMIN_PW + '\nmore'}, 'one line'),
                        ({'password_again': ADMIN_PW + 'x'}, 'not the same'), ({'name': '', 'password': ADMIN_PW}, 'needs a name')):
            with self.assertRaises(ed.DeployError, msg=fa) as cm:
                ed.check(self.conn, self.answers(controller=self.ctl(**fa)))
            self.assertIn(why, str(cm.exception))
            self.assertNotIn(ADMIN_PW, str(cm.exception))
        a = ed.check(self.conn, self.answers(controller=self.ctl(name=' Alice ', password_again=ADMIN_PW)))
        self.assertEqual(a['controller']['first_admin'], {'name': 'alice', 'email': 'alice@example.org'})

    def test_the_password_goes_to_the_vault_for_that_step_on_that_host_and_nowhere_else(self):
        got = self.staged()
        first, t = self.ctl_task(got)
        self.assertEqual((t['params']['admin_user'], t['params']['admin_email'], t['params']['admin_secret']),
                         ('alice', 'alice@example.org', ec.ADMIN_SECRET))
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(v.credential(ec.ADMIN_SECRET, host='exit1', step='edge-controller')['password'], ADMIN_PW)
            for host, step in (('nas', 'edge-controller'), ('exit1', 'edge-exit')):
                with self.assertRaises(vault.VaultError):
                    v.credential(ec.ADMIN_SECRET, host=host, step=step)
        self.assertIn(('edge-first-admin', 'edge-controller', 'file'), secretstore.plan_secrets(self.conn, first)['exit1'])
        script = changes.script(self.conn, first)
        self.assertIn("t_edge_controller", script)
        self.assertRegex(script, r" alice alice@example\.org edge-first-admin")
        rows = [json.dumps(r) for r in self.conn.all('SELECT body_json FROM change_plans')]
        rows += [str(r) for r in self.conn.all('SELECT key, value_json FROM settings')]
        rows += [str(r) for r in self.conn.all('SELECT * FROM audit_log')]
        rows += [script, json.dumps(got)]
        self.assertEqual([r for r in rows if ADMIN_PW in r], [])
        self.assertIn('first admin of its sign-in service', ' '.join(got['notes']))
        self.assertEqual(PRODUCT.findall(' '.join(got['notes'])), [])
        self.assertEqual(alerts.get_setting(self.conn, ed.DEPLOY_KEY)['controller']['first_admin'], {'name': 'alice', 'email': 'alice@example.org'})

    def test_a_save_again_keeps_it_and_once_the_user_exists_it_leaves_the_vault(self):
        self.staged()
        got = ed.stage(self.conn, self.answers(controller=self.ctl(password='')), 'gabe', db=self.db)
        first, t = self.ctl_task(got)
        self.assertEqual(t['params']['admin_user'], 'alice', 'the password from the first save is still in the vault')
        steps_edgectl._on_ctl_output(self.db, 'exit1', [t], 'ok: x\nEDGE-FIRST-ADMIN name=alice\n')
        self.assertFalse(ec.has_secret(self.conn, ec.ADMIN_SECRET))
        self.assertEqual(alerts.get_setting(self.conn, ec.FIRST_ADMIN_KEY)['name'], 'alice')
        self.assertNotIn(ec.ADMIN_SECRET, [w[0] for w in secretstore.plan_secrets(self.conn, first).get('exit1', [])],
                         'a rerun finds the user and needs no password')
        got = ed.stage(self.conn, self.answers(controller=self.ctl(password='')), 'gabe', db=self.db)
        _, t = self.ctl_task(got)
        self.assertEqual((t['params']['admin_user'], t['params']['admin_secret']), ('', ''))
        self.assertIn('is the first admin of the edge controller\'s sign-in service already', ' '.join(got['notes']))

    def test_a_marker_line_alone_takes_it_out_not_a_run_that_ended(self):
        self.staged()
        steps_edgectl._on_ctl_output(self.db, 'exit1', [], 'conflict: the first admin alice was not made: there is a user\n')
        self.assertTrue(ec.has_secret(self.conn, ec.ADMIN_SECRET))

    def test_no_password_for_a_controller_that_does_not_run_yet_is_refused(self):
        with self.assertRaises(ed.DeployError) as cm:
            ed.plan_tasks(self.conn, self.answers(controller=self.ctl(password='')))
        self.assertIn('needs a password', str(cm.exception))

    def test_a_controller_that_runs_already_or_was_adopted_is_left_alone(self):
        ec.pin_deployed(self.conn, 'https://edge.example.net:8470', 'a' * 64, 'b' * 64, 'system', host='exit1')
        made = ed.plan_tasks(self.conn, self.answers(controller=self.ctl(password='')))
        t = next(t for t in made['tasks'] if t['type'] == 'edge-controller')
        self.assertEqual(t['params']['admin_user'], '', 'Add hosts: the controller runs, and no new password was given')
        ec.forget(self.conn, 'gabe')
        row = {'url': 'https://edge.home.example:8470', 'controller': 'a' * 64, 'tls_sha256': 'b' * 64, 'how': 'adopted', 'client': 'main',
               'host': None, 'pinned_at': 1, 'pinned_by': 'gabe', 'nodes_hosts': {}, 'cert_offered': None}
        ec._save(self.conn, row, 'gabe')
        got = ed.stage(self.conn, self.answers(controller={'host': 'exit1', 'first_admin': self.fa()}), 'gabe', db=self.db)
        self.assertNotIn('edge-controller', [t['type'] for p in got['plans'] for t in changes.get_plan(self.conn, p['id'])['tasks']])
        self.assertFalse(ec.has_secret(self.conn, ec.ADMIN_SECRET), 'an adopted controller\'s users are whoever installed it\'s')

    def test_forgetting_the_edge_takes_a_password_not_used_yet(self):
        self.staged()
        ec.forget(self.conn, 'gabe')
        self.assertFalse(ec.has_secret(self.conn, ec.ADMIN_SECRET))

    def test_its_step_fields_take_the_name_and_email_only(self):
        fields = {f['name']: f for f in changes.TYPES['edge-controller']['fields']}
        self.assertEqual((fields['admin_user']['kind'], fields['admin_email']['kind'], fields['admin_secret']['kind']), ('edgeuser', 'edgeemail', 'name'))
        self.assertNotIn('admin_secret', secretstore.secret_fields(changes.TYPES['edge-controller']),
                         'delivered while the vault has it (SECRETS_OF), never asked for once the user exists')
        p = {'admin_user': 'alice', 'admin_email': 'x"; rm -rf /', 'admin_secret': ec.ADMIN_SECRET}
        self.assertEqual(steps_edgectl._admin_words(p), ['', '', ''])


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class FirstAdminScript(td.ControllerScript):
    """t_edge_controller's first admin against the stand-in docker: made once, its password on stdin and then gone from the host."""

    def setUp(self):
        super().setUp()
        for tool in ('head', 'tail'):
            if shutil.which(tool):
                (self.d / 'sys' / tool).symlink_to(shutil.which(tool))
        fake = self.d / 'fake'
        docker = self.d / 'bin' / 'docker'
        text = docker.read_text().replace('      *" exec "*) exit 0 ;;', f'''      *" authelia user list "*) if [ -e {fake}/users ]; then printf '[\\n {{\\n  "username": "%s"\\n }}\\n]\\n' "$(cat {fake}/users)"; else echo "[]"; fi ;;
      *" authelia user add "*) cat >{fake}/password; echo "$*" >{fake}/add; echo alice >{fake}/users; echo "added alice" ;;
      *" exec "*) exit 0 ;;''')
        docker.write_text(text)

    def admin_args(self, secret='edge-first-admin'):
        return self.args() + ('', 'alice', 'alice@example.org', secret)

    def test_the_first_admin_is_made_once_with_the_password_on_stdin(self):
        secret = self.d / 'secrets' / 'edge-first-admin'
        secret.write_text(ADMIN_PW + '\n')
        self.run_step(True, *(self.args() + ('', '', '', '')))
        code, out = self.run_step(False, *self.admin_args())
        self.assertIn('would: make alice the first admin', out)
        self.assertFalse((self.d / 'fake' / 'users').exists())
        code, out = self.run_step(True, *self.admin_args())
        self.assertEqual(code, 0, out)
        self.assertEqual((self.d / 'fake' / 'password').read_text(), ADMIN_PW + '\n')
        self.assertIn('authelia user add alice --role admin --email alice@example.org --password-stdin', (self.d / 'fake' / 'add').read_text())
        self.assertFalse(secret.exists(), 'the password leaves the host once the user exists')
        self.assertNotIn(ADMIN_PW, out)
        self.assertIn('EDGE-FIRST-ADMIN name=alice', out)
        self.assertTrue(steps_edgectl.PIN.search(out), 'the controller is pinned whatever happens to the first admin')
        (self.d / 'fake' / 'add').unlink()
        code, out = self.run_step(True, *self.admin_args())
        self.assertEqual(code, 0, out)
        self.assertIn('alice is a user of the sign-in service already: left as it is', out)
        self.assertFalse((self.d / 'fake' / 'add').exists())

    def test_with_no_password_here_it_says_how_to_make_the_user(self):
        code, out = self.run_step(True, *self.admin_args())
        self.assertNotEqual(code, 0)
        self.assertIn('authelia user add alice --role admin', out)
        self.assertTrue(steps_edgectl.PIN.search(out))
        code, out = self.run_step(True, *(self.args() + ('', '', '', '')))
        self.assertEqual(code, 0, out)
        self.assertNotIn('first admin', out)


class Checklist(Case):
    def answers(self, **over):
        a = super().answers(**over)
        a.setdefault('domains', [{'name': 'example.org', 'kind': 'external', 'hosting': 'exits', 'exits': ['exit1', 'exit2']},
                                 {'name': 'example.com', 'kind': 'external', 'hosting': 'manual'}])
        a['resource'] = a.get('resource') and {**a['resource'], 'domain': 'files.example.com'}
        return a

    def save(self, **over):
        ec.ensure_key(self.db, self.conn)
        ctl = {'host': 'exit1', 'domain': 'edge.example.net', 'port': 8470, 'main_host': 'nas',
               'first_admin': {'name': 'alice', 'email': '', 'password': ADMIN_PW}}
        return ed.stage(self.conn, self.answers(controller=ctl, exits=[{'host': 'exit1'}, {'host': 'exit2'}], **over), 'gabe', db=self.db)

    def item(self, st, id_):
        return next((i for i in st['items'] if i['id'] == id_), None)

    def group(self, plan_id, state):
        plan = changes.get_plan(self.conn, plan_id)
        self.conn.execute("""INSERT INTO deploy_groups (group_id, kind, ref, mode, title, state, digest, actor, started_at)
                             VALUES (:g, 'changes', :r, 'apply', 'x', :s, :d, 'gabe', :t)""",
                          {'g': f'g{plan_id}{state}', 'r': str(plan_id), 's': state, 'd': changes.plan_hash(plan),
                           't': 100 + len(state)})

    def test_nothing_saved_nothing_to_show(self):
        self.assertEqual(edgesetup.status(self.conn), {'active': False, 'done': False, 'items': []})

    def test_after_save_the_plans_in_order_and_what_each_item_waits_for(self):
        got = self.save()
        st = edgesetup.status(self.conn)
        self.assertTrue(st['active'])
        self.assertFalse(st['done'])
        self.assertEqual([i['id'] for i in st['items']], ['plans', 'exits', 'registrar', 'dns', 'page', 'followup', 'resource'])
        plans = self.item(st, 'plans')
        self.assertEqual([(p['name'], p['order'], p['state']) for p in plans['plans']],
                         [(p['name'], i, 'not-applied') for i, p in enumerate(got['plans'][:-1], 1)])
        self.assertEqual((plans['status'], plans['next']), ('action', got['plans'][0]['id']))
        self.assertEqual(self.item(st, 'followup')['plan']['name'], ed.FOLLOWUP)
        self.assertEqual(self.item(st, 'exits')['status'], 'unknown')
        self.assertEqual(self.item(st, 'page')['status'], 'waiting')
        self.assertEqual(self.item(st, 'resource')['status'], 'waiting')
        reg = self.item(st, 'registrar')
        self.assertEqual(reg['status'], 'action')
        dom = reg['domains'][0]
        self.assertEqual([n['value'] for n in dom['nameservers']], ['ns1.example.org', 'ns2.example.org'])
        self.assertEqual([(g['name'], g['type'], g['value'], g['exit']) for g in dom['glue']],
                         [('ns1.example.org', 'A', td.PUBLIC, 'exit1'), ('ns2.example.org', 'A', '81.169.145.8', 'exit2')])
        self.assertEqual(dom['glue'][0]['text'], f'ns1.example.org. A {td.PUBLIC}')
        self.assertIsNone(dom['ds'])
        self.assertIn('DNSSEC', dom['ds_text'])
        dns = self.item(st, 'dns')
        self.assertEqual([(r['name'], r['type'], r['value'], r['where']) for r in dns['records']],
                         [('files.example.com', 'A', td.PUBLIC, 'public'), ('files.example.com', 'A', '81.169.145.8', 'public')])
        page = self.item(st, 'page')
        self.assertEqual((page['first_admin'], page['first_admin_made'], page['code']['from_api']), ('alice', False, False))
        self.assertIn('authelia codes', page['code']['command'])
        text = ' '.join(i['title'] + ' ' + i['text'] for i in st['items'])
        self.assertEqual(PRODUCT.findall(text), [], 'the texts name no product (the command is a command)')

    def test_the_plan_states_follow_the_engine_and_the_marks(self):
        got = self.save()
        pid = got['plans'][0]['id']
        self.group(pid, 'running')
        st = edgesetup.status(self.conn)
        self.assertEqual(self.item(st, 'plans')['plans'][0]['state'], 'running')
        self.assertEqual(self.item(st, 'plans')['status'], 'waiting')
        self.group(pid, 'failed')
        self.conn.execute("UPDATE deploy_groups SET started_at = 999 WHERE state = 'failed'")
        self.assertEqual(self.item(edgesetup.status(self.conn), 'plans')['plans'][0]['state'], 'failed')
        for p in got['plans']:
            changes.mark_ran(self.conn, p['id'], 'gabe')
        st = edgesetup.status(self.conn)
        self.assertEqual({p['state'] for p in self.item(st, 'plans')['plans']}, {'done'})
        self.assertEqual((self.item(st, 'plans')['status'], self.item(st, 'followup')['status']), ('done', 'done'))
        # saved again with other tasks: the plan is a new version, to apply again
        self.save(sites=[], resource=None)
        self.assertNotEqual(self.item(edgesetup.status(self.conn), 'plans')['status'], 'done')
        # a plan deleted in Changes
        changes_plans = alerts.get_setting(self.conn, ec.SETUP_KEY)['plans']
        self.conn.execute('DELETE FROM change_plans WHERE plan_id = :i', {'i': changes_plans[0]['id']})
        self.assertEqual(self.item(edgesetup.status(self.conn), 'plans')['plans'][0]['state'], 'missing')

    def test_joined_exits_the_page_and_the_marks(self):
        self.save()
        ec.pin_deployed(self.conn, 'https://edge.example.net:8470', 'a' * 64, 'b' * 64, 'system', host='exit1')
        alerts.set_setting(self.conn, ec.STATUS_KEY, {'ok': True, 'at': 1000, 'tried_at': 1000,
                                                      'data': {'nodes': [{'name': 'exit1', 'kind': 'exit', 'last_pull': 990}],
                                                               'resources': [{'name': 'files', 'domain': 'files.example.com', 'public': True}]}}, 'system')
        st = edgesetup.status(self.conn)
        ex = self.item(st, 'exits')
        self.assertEqual(([e['joined'] for e in ex['exits']], ex['status']), ([True, False], 'waiting'))
        self.assertIn('exit2', ex['text'])
        page = self.item(st, 'page')
        self.assertEqual((page['status'], page['url'], page['tls_sha256']), ('action', 'https://edge.example.net:8470', 'b' * 64))
        self.assertEqual(self.item(st, 'resource')['status'], 'unknown')
        steps_edgectl._on_first_admin(self.db, 'EDGE-FIRST-ADMIN name=alice\n')
        self.assertTrue(self.item(edgesetup.status(self.conn), 'page')['first_admin_made'])
        for i in ('registrar', 'dns', 'page'):
            st = edgesetup.mark(self.conn, i, True, 'gabe')
        self.assertEqual([(i['id'], i['marked']) for i in st['items'] if i['status'] == 'done'], [('registrar', True), ('dns', True), ('page', True)])
        self.assertEqual(edgesetup.mark(self.conn, 'dns', False, 'gabe')['items'][3]['status'], 'action')
        with self.assertRaises(ed.DeployError):
            edgesetup.mark(self.conn, 'plans', True, 'gabe')

    def test_a_sign_in_portal_the_edge_cannot_write_is_listed_and_a_mark_does_not_cover_it(self):
        self.save()
        for i in ('dns',):
            edgesetup.mark(self.conn, i, True, 'gabe')
        self.assertEqual(self.item(edgesetup.status(self.conn), 'dns')['status'], 'done')
        # the edge controller reports a record it cannot put in place itself: an exit's portal on a domain it does not host (issue #23)
        portal = {'name': 'auth.example.com', 'type': 'A', 'value': td.PUBLIC, 'of': 'exit exit1\'s sign-in portal', 'exit': 'exit1'}
        alerts.set_setting(self.conn, ec.STATUS_KEY, {'ok': True, 'at': 1000, 'tried_at': 1000, 'data': {'dns_by_hand': [portal, {'bad': 1}]}},
                           'system')
        dns = self.item(edgesetup.status(self.conn), 'dns')
        self.assertEqual(dns['status'], 'action', 'marked before the portal was there: the mark does not cover it')
        self.assertIn(('auth.example.com', 'A', td.PUBLIC, 'exit exit1\'s sign-in portal'),
                      [(r['name'], r['type'], r['value'], r.get('of')) for r in dns['records']])
        self.assertEqual(len(dns['records']), 3, 'the resource\'s two, and the portal\'s; nothing from a malformed entry')
        self.assertEqual(edgesetup.mark(self.conn, 'dns', True, 'gabe')['items'][3]['status'], 'done')
        self.save()                                         # saved again as it was: the mark, and what it covered, stay
        self.assertEqual(self.item(edgesetup.status(self.conn), 'dns')['status'], 'done')

    def test_the_page_names_its_address_for_a_browser_not_this_controllers_way_in(self):
        self.save()
        ec.pin_deployed(self.conn, 'https://edge.example.net:8470', 'a' * 64, 'b' * 64, 'system', host='exit1')
        row = ec.get(self.conn)
        page = self.item(edgesetup.status(self.conn), 'page')
        self.assertIn('Open https://edge.example.net:8470 and check', page['text'])
        if row.get('admin_url') and row['admin_url'] != row['url']:
            self.assertNotIn(row['admin_url'], page['text'])

    def test_the_follow_up_waits_for_the_plans_and_the_exits(self):
        got = self.save()
        fu = self.item(edgesetup.status(self.conn), 'followup')
        self.assertEqual(fu['status'], 'waiting')
        self.assertIn('Do not apply it before', fu['text'])
        for p in got['plans'][:-1]:
            changes.mark_ran(self.conn, p['id'], 'gabe')
        self.assertEqual(self.item(edgesetup.status(self.conn), 'followup')['status'], 'waiting', 'the exits have not joined yet')
        alerts.set_setting(self.conn, ec.STATUS_KEY, {'ok': True, 'at': 1000, 'tried_at': 1000, 'data': {'nodes': [
            {'name': 'exit1', 'kind': 'exit'}, {'name': 'exit2', 'kind': 'exit'}]}}, 'system')
        fu = self.item(edgesetup.status(self.conn), 'followup')
        self.assertEqual(fu['status'], 'action')
        self.assertIn('Every exit has joined', fu['text'])

    def test_one_nameserver_exit_is_ns1_and_ns2_at_the_registrar(self):
        got = self.save(domains=[{'name': 'example.org', 'kind': 'external', 'hosting': 'exits', 'exits': ['exit1']}])
        dom = self.item(edgesetup.status(self.conn), 'registrar')['domains'][0]
        self.assertEqual([n['value'] for n in dom['nameservers']], ['ns1.example.org', 'ns2.example.org'], 'as the edge controller serves it')
        self.assertEqual([(g['name'], g['value'], g['exit']) for g in dom['glue']],
                         [('ns1.example.org', td.PUBLIC, 'exit1'), ('ns2.example.org', td.PUBLIC, 'exit1')])
        self.assertIn('no redundancy', dom['one_server'])
        note = next(n for n in got['notes'] if n.startswith('example.org:'))
        self.assertIn(f'ns1.example.org, ns2.example.org with glue ns1.example.org = {td.PUBLIC}, ns2.example.org = {td.PUBLIC}', note)
        self.assertIn('A second exit takes ns2.example.org', note)
        self.save()
        self.assertIsNone(self.item(edgesetup.status(self.conn), 'registrar')['domains'][0]['one_server'], 'two exits: no warning')

    def test_a_save_again_keeps_the_marks_of_what_it_left_as_it_was(self):
        got = self.save()
        self.assertTrue(got['password_stored'])
        for i in ('registrar', 'dns', 'page', 'resource'):
            edgesetup.mark(self.conn, i, True, 'gabe')
        self.save()                                         # Add hosts with nothing changed: every mark stays
        self.assertEqual(alerts.get_setting(self.conn, ec.SETUP_KEY)['done'], ['registrar', 'dns', 'page', 'resource'])
        # another nameserver exit: the registrar's records change, and so do the DNS records by hand; the page and resource do not
        self.save(domains=[{'name': 'example.org', 'kind': 'external', 'hosting': 'exits', 'exits': ['exit1']},
                           {'name': 'example.com', 'kind': 'external', 'hosting': 'manual'}])
        self.assertEqual(alerts.get_setting(self.conn, ec.SETUP_KEY)['done'], ['dns', 'page', 'resource'])
        st = edgesetup.status(self.conn)
        self.assertEqual(self.item(st, 'registrar')['status'], 'action')

    def test_the_resource_check_and_forgetting_the_edge(self):
        self.save()
        with mock.patch.object(edgesetup, 'PROBE', lambda d: {'ok': False, 'code': None, 'error': 'no answer (timed out)'}):
            st = edgesetup.check_resource(self.conn, 'gabe')
        r = self.item(st, 'resource')
        self.assertEqual(r['status'], 'action')
        self.assertIn('hairpin', r['text'])
        with mock.patch.object(edgesetup, 'PROBE', lambda d: {'ok': True, 'code': 302, 'error': None}):
            st = edgesetup.check_resource(self.conn, 'gabe')
        self.assertEqual(self.item(st, 'resource')['status'], 'done')
        self.assertEqual(self.item(st, 'resource')['check']['code'], 302)
        ec.forget(self.conn, 'gabe')
        self.assertFalse(edgesetup.status(self.conn)['active'])

    def test_the_probe_takes_an_answer_below_500_and_says_why_not(self):
        class Fake:
            def __init__(self, code=None, exc=None):
                self.code, self.exc = code, exc

            def __call__(self, *a, **k):
                return self

            def request(self, *a, **k):
                if self.exc:
                    raise self.exc

            def getresponse(self):
                return mock.Mock(status=self.code)

            def close(self):
                pass
        for fake, ok, says in ((Fake(401), True, None), (Fake(502), False, 'target is not reached'),
                               (Fake(exc=OSError('Connection refused')), False, 'no answer (Connection refused)')):
            with mock.patch.object(edgesetup.http.client, 'HTTPSConnection', fake):
                got = edgesetup.probe('files.example.com')
            self.assertEqual(got['ok'], ok)
            if says:
                self.assertIn(says, got['error'])


class Routes(Case):
    def setUp(self):
        super().setUp()
        users.create(self.conn, 'root', PW, 'admin')
        users.create(self.conn, 'vic', PW, 'viewer')
        self.web = server.create_app(server.App(self.db), 's' * 48)

    def as_user(self, name):
        c = self.web.test_client()
        self.assertEqual(sign_in(c, name).status_code, 200)
        return c

    def test_the_checklist_reads_as_the_edge_tab_and_its_marks_take_plans_edit(self):
        root, vic = self.as_user('root'), self.as_user('vic')
        self.assertEqual(vic.get('/api/edge/setup-status').get_json(), {'active': False, 'done': False, 'items': []})
        ctl = {'host': 'exit1', 'domain': 'edge.example.net', 'port': 8470, 'main_host': 'nas',
               'first_admin': {'name': 'alice', 'email': '', 'password': ADMIN_PW}}
        r = root.post('/api/edge/plan', json={'answers': self.answers(controller=ctl)})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertNotIn(ADMIN_PW, r.get_data(as_text=True))
        st = vic.get('/api/edge/setup-status').get_json()
        self.assertTrue(st['active'])
        self.assertEqual(vic.post('/api/edge/setup-status/mark', json={'item': 'page'}).status_code, 403)
        self.assertEqual(vic.post('/api/edge/setup-status/check', json={}).status_code, 403)
        r = root.post('/api/edge/setup-status/mark', json={'item': 'page', 'done': True})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(next(i for i in r.get_json()['items'] if i['id'] == 'page')['marked'])
        self.assertEqual(root.post('/api/edge/setup-status/mark', json={'item': 'nope'}).status_code, 400)
        self.assertEqual([r for r in self.conn.all('SELECT * FROM audit_log') if ADMIN_PW in str(r)], [])

    def test_check_answers_says_what_save_would_and_saves_nothing(self):
        vic = self.as_user('vic')
        ok = vic.post('/api/edge/check', json={'answers': self.answers()}).get_json()
        self.assertEqual((ok['ok'], ok['controller']['admin'], ok['controller']['admin_via']), (True, 'edge', 'exit1'))
        self.assertEqual({e['name']: e['address'] for e in ok['exits']}, {'exit1': td.PUBLIC, 'exit2': '81.169.145.8'})
        bad = vic.post('/api/edge/check', json={'answers': self.answers(controller={'host': 'exit1', 'domain': 'edge.example.net'})}).get_json()
        self.assertEqual(bad['ok'], False)
        self.assertIn('say which host this controller runs on', bad['error'])
        self.assertEqual(self.conn.scalar('SELECT COUNT(*) FROM change_plans'), 0)


if __name__ == '__main__':
    unittest.main()
