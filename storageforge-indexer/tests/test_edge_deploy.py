"""The edge deploy wizard's plan (the SF Edge design, phase 7): candidates from the index with why the others are greyed; the answers as
one ordinary change plan in the order the deploy needs (the edge controller's host, the tokens into the vault, the other nodes' hosts,
the forwards, the exits' addresses and first resource), a Proxmox VE exit in an existing guest or in a new one first, removal from
where things stand; the edge-controller step's script against a stand-in docker; and the steps run in the controller against a real
edge controller in this process. Nothing here runs install.sh, docker, SSH or a firewall on this machine."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import base64
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dbfactory
import yaml
from edgefake import Edge
from storageforge_edge import admin, composefiles, dnsprimary
from storageforge_index import changes, edgeconnection as ec, edgedeploy as ed, secretstore, steps_edgectl, steps_tunnels, vault

SECRET = 's' * 48
ROOT = Path(__file__).resolve().parent.parent
PUBLIC, PVE_PUBLIC = '81.169.145.7', '85.214.1.9'     # global addresses: the documentation ranges are not


def nic(name, *ips, kind='ethernet'):
    return {'name': name, 'kind': kind, 'state': 'up', 'addresses': [{'ip': ip, 'prefix': 24} for ip in ips]}


def lsn(proto, port, addr='*'):
    return {'proto': proto, 'addr': addr, 'port': port, 'scope': 'any' if addr in ('*', '0.0.0.0') else 'address'}


HOSTS = {
    # name: (os, interfaces, listeners, docker, proxmox)
    'exit1': ('Debian GNU/Linux 13 (trixie)', [nic('eth0', PUBLIC)], [lsn('tcp', 22)], True, False),
    'exit2': ('Ubuntu 24.04.1 LTS', [nic('eth0', '81.169.145.8')], [], False, False),
    'nas': ('Debian GNU/Linux 13 (trixie)', [nic('eth0', '192.168.1.10')], [lsn('tcp', 443)], False, False),
    'web': ('Debian GNU/Linux 13 (trixie)', [nic('eth0', '81.169.145.9')], [lsn('tcp', 443)], True, False),
    'old': ('Alpine Linux v3.20', [nic('eth0', '81.169.145.10')], [], True, False),
    'pve': ('Debian GNU/Linux 13 (trixie)', [nic('vmbr0', PVE_PUBLIC, kind='bridge'), nic('vmbr1', '10.10.10.1', kind='bridge')], [lsn('tcp', 8006)], False, True),
    'guest1': ('Debian GNU/Linux 13 (trixie)', [nic('eth0', '10.10.10.20')], [], True, False),
}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.db = dbfactory.make(self, self.tmp / 'index.db')
        self.conn = self.db.connect()
        self.addCleanup(self.conn.close)
        self.db.migrate(self.conn)
        env = mock.patch.dict(os.environ, {'STORAGEFORGE_VAULT_SECRET': SECRET, 'STORAGEFORGE_BACKUP_DIR': str(self.tmp / 'backups')})
        env.start()
        self.addCleanup(env.stop)
        for name in ('STORAGEFORGE_ENCLAVE', 'STORAGEFORGE_VAULT_SECRET_FILE'):
            os.environ.pop(name, None)
        vault.Vault(self.db, self.conn, SECRET.encode()).init()
        for name, (osn, ifaces, listeners, _, _) in HOSTS.items():
            self.conn.execute('INSERT INTO hosts (hostname, ssh_host, inventory_json) VALUES (:n, :n, :i)',
                              {'n': name, 'i': json.dumps({'os': osn, 'packages': 'apt 3.0\n'})})
            hid = self.conn.scalar('SELECT host_id FROM hosts WHERE hostname = :n', {'n': name})
            self.conn.execute('INSERT INTO host_network (host_id, data_json, updated_at) VALUES (:h, :d, 1)',
                              {'h': hid, 'd': json.dumps({'interfaces': ifaces, 'listeners': listeners, 'unreadable': [], 'routes': [], 'neighbours': [],
                                                          'dns': {'nameservers': [], 'search': []}})})
        facts = mock.patch('storageforge_index.toolbox.host_facts',
                           lambda conn, h: {'pm': 'apt', 'docker': HOSTS.get(h, (0, 0, 0, False))[3], 'podman': False, 'platform': None, 'scanned': True})
        pve = mock.patch('storageforge_index.pvenode.is_proxmox_host', lambda conn, h, m=None: HOSTS.get(h, (0, 0, 0, 0, False))[4])
        for p in (facts, pve):
            p.start()
            self.addCleanup(p.stop)
        self.port = 53311
        ec.alerts.set_setting(self.conn, ed.DEPLOY_KEY, {'wg_port': self.port}, 'test')

    def answers(self, **over):
        a = {'placement': 'exit', 'controller': {'host': 'exit1', 'domain': 'edge.example.net', 'port': 8470, 'main_host': 'nas'},
             'exits': [{'host': 'exit1'}, {'host': 'exit2', 'standby_of': 'exit1'}], 'sites': [{'host': 'nas', 'allow': ['192.168.1.10:443']}],
             'resource': {'name': 'files', 'domain': 'files.example.org', 'site': 'nas', 'address': '192.168.1.10', 'port': 443, 'rule': 'public'}}
        a.update(over)
        return a


class Candidates(Base):
    def test_only_candidates_are_selectable_and_the_others_say_why(self):
        c = ed.candidates(self.conn)
        by = {x['host']: x for x in c['exits']}
        self.assertTrue(by['exit1']['ok'])
        self.assertTrue(by['exit2']['ok'])
        self.assertTrue(by['exit2']['needs_docker'])
        self.assertIn('no public IPv4 address on it', by['nas']['why'])
        self.assertIn('tcp/443 is in use', ' '.join(by['web']['why']))
        self.assertIn('not a supported distribution', ' '.join(by['old']['why']))
        self.assertEqual(c['wg_port'], self.port)
        self.assertEqual([p['host'] for p in c['proxmox']], ['pve'])
        self.assertIn('exit', c['placements'])
        self.assertTrue({s['host']: s for s in c['sites']}['nas']['ok'])

    def test_the_wireguard_port_in_use_greys_an_exit(self):
        why = ed._exit_reasons({**ed.facts(self.conn, 'exit1', 22), 'busy': {'udp/53311': 'wg-quick'}}, 53311)
        self.assertIn('udp/53311 is in use (wg-quick)', why)


class Plan(Base):
    def test_the_answers_as_plans_in_the_order_the_deploy_needs(self):
        made = ed.plan_tasks(self.conn, self.answers())
        # exit1 has a public address only: the page is on 127.0.0.1 there, and this controller (on nas, at home) gets in over the
        # edge network, as a device of exit1: the edge controller first, its tunnel here next, then the rest
        self.assertEqual([(n, [(t['type'], t['host']) for t in ts]) for n, ts in made['plans']], [
            ('Edge: set up the edge controller', [('edge-controller', 'exit1'), ('edge-exit', 'exit1'), ('edge-admin-device', 'exit1')]),
            ('Edge: this controller\'s tunnel to it', [('edge-admin-link', 'nas')]),
            # the exits first, then the sites (a site enrols through an exit that has joined)
            ('Edge: set up', [('edge-enrol', 'edge:controller'), ('runtime-install', 'exit2'), ('edge-exit', 'exit2'),
                              ('edge-enrol', 'edge:controller'), ('runtime-install', 'nas'), ('edge-site', 'nas'), ('edge-configure', 'edge:controller')]),
            ('Edge: the rest, once the exits have joined', [('edge-cert', 'exit1'), ('edge-route', 'exit1'), ('edge-cert', 'exit2'), ('edge-route', 'exit2')])])
        ctl = made['tasks'][0]['params']
        self.assertEqual((ctl['nodes'], ctl['url'], ctl['wg_port']), (f'exit1:exit:{PUBLIC}', 'https://edge.example.net:8470', str(self.port)))
        self.assertEqual((ctl['bind'], ctl['public_ok'], ctl['admin'], ctl['guard']), ('127.0.0.1', False, 'edge', '127.0.0.0/8 ::1/128'))
        local = next(t['params'] for t in made['tasks'] if t['type'] == 'edge-exit' and t['host'] == 'exit1')
        self.assertEqual(local['devices_port'], str(self.port + 1), 'the exit with the controller takes remote devices: this controller is one')
        dev = next(t['params'] for t in made['tasks'] if t['type'] == 'edge-admin-device')
        self.assertEqual((dev['exit'], dev['client'], dev['secret']), ('exit1', 'main', 'edge-admin-wg-psk'))
        enrol = {t['params']['node']: t['params'] for t in made['tasks'] if t['type'] == 'edge-enrol'}
        self.assertEqual(enrol['nas']['allow'], '192.168.1.10:443/tcp')
        self.assertEqual(enrol['exit2']['target'], 'exit2')
        self.assertTrue(enrol['exit2']['endpoint'], 'the controller calls the exit at its public address to enrol it')
        self.assertEqual(enrol['nas'].get('endpoint', ''), '')
        # no node is given the controller's URL: they enrol and pull over the edge network
        self.assertEqual({t['params']['url'] for t in made['tasks'] if t['type'] in ('edge-exit', 'edge-site')}, {''})
        conf = made['tasks'][-1]['params']
        self.assertEqual((conf['resource'], conf['exits'], conf['rule']), ('files', 'exit1:active exit2:standby', 'public'),
                         'answers saved before several exits: the standby of the first exit is its standby')
        self.assertIn(f'exit1={PUBLIC}', conf['endpoints'])
        self.assertEqual([(t['type'], t['host']) for t in made['followup']],
                         [('edge-cert', 'exit1'), ('edge-route', 'exit1'), ('edge-cert', 'exit2'), ('edge-route', 'exit2')])

    def test_it_saves_as_ordinary_plans_and_its_secrets_are_the_vaults_but_one_made_on_the_host(self):
        ec.ensure_key(self.db, self.conn)
        got = ed.stage(self.conn, self.answers(), 'gabe', db=self.db)
        self.assertEqual([p['name'] for p in got['plans']], ['Edge: set up the edge controller', 'Edge: this controller\'s tunnel to it', 'Edge: set up',
                                                             'Edge: the rest, once the exits have joined'])
        self.assertEqual((got['plan_id'], got['followup_id']), (got['plans'][0]['id'], got['plans'][-1]['id']))
        first, tunnel, rest = (changes.get_plan(self.conn, p['id']) for p in got['plans'][:3])
        wants = secretstore.plan_secrets(self.conn, first)
        self.assertEqual(wants, {'exit1': [('edge-admin-wg-psk', 'edge-admin-device', 'file')]},
                         'the token of the exit on the controller\'s host is made there; the preshared key of this controller\'s device is the vault\'s')
        self.assertEqual(secretstore.plan_secrets(self.conn, tunnel),
                         {'nas': [('edge-admin-wg-key', 'edge-admin-link', 'file'), ('edge-admin-wg-psk', 'edge-admin-link', 'file')]})
        wants = secretstore.plan_secrets(self.conn, rest)
        self.assertEqual([w[0] for w in wants['nas']], ['edge-token-nas'])
        self.assertEqual([w[0] for w in wants['exit2']], ['edge-token-exit2'])
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertEqual(len(base64.b64decode(v.credential('edge-admin-wg-key', host='nas', step='edge-admin-link')['password'])), 32)
            with self.assertRaises(vault.VaultError):
                v.credential('edge-admin-wg-key', host='exit1', step='edge-admin-device')
            v.credential('edge-admin-wg-psk', host='exit1', step='edge-admin-device')
        for plan in (first, rest):
            chk = changes.check(self.conn, plan)
            edge_crit = [(t['title'], i['text']) for t in chk['tasks'] for i in t['items']
                         if i['level'] == 'crit' and any(w in t['title'].lower() for w in ('edge', 'enrol', 'device'))]
            self.assertEqual(edge_crit, [])
        # the tunnel cannot be checked clean before the device is made: it says so
        self.assertIn('apply the plan with the edge-admin-device step first',
                      ' '.join(i['text'] for t in changes.check(self.conn, tunnel)['tasks'] for i in t['items'] if i['level'] == 'crit'))
        text = changes.script(self.conn, first)
        self.assertIn('t_edge_controller', text)
        self.assertIn('t_edge_admin_device', text)
        self.assertIn('runs in the', changes.script(self.conn, rest))          # the controller steps are named in the script, not run by it
        # the same hosts again keep the key: the device is not replaced
        pub = ec.alerts.get_setting(self.conn, ec.WG_SETTING)['public']
        ed.stage(self.conn, self.answers(), 'gabe', db=self.db)
        self.assertEqual(ec.alerts.get_setting(self.conn, ec.WG_SETTING)['public'], pub)

    def test_a_proxmox_exit_in_a_guest_gets_its_forwards_but_never_the_controllers_port_when_it_runs_there(self):
        a = self.answers(controller={'host': 'guest1', 'domain': 'edge.example.net', 'port': 8470, 'bind': '0.0.0.0', 'main_host': 'nas'},
                         exits=[{'host': 'guest1', 'via': {'pve': 'pve', 'iface': 'vmbr0'}}], sites=[{'host': 'nas', 'allow': ['192.168.1.10:443']}],
                         resource=None)
        made = ed.plan_tasks(self.conn, a)
        dnat = next(t for t in made['tasks'] if t['type'] == 'edge-dnat')
        self.assertEqual(dnat['host'], 'pve')
        p = dnat['params']
        self.assertNotIn('api_port', p)
        # this controller (nas, another network) reaches the edge controller as a device of that exit: its devices' port is forwarded too
        self.assertEqual((p['public'], p['exit'], p['wg_ports'], p['rollback']), (PVE_PUBLIC, '10.10.10.20', f'{self.port} {self.port + 1}', '10'))
        rules = composefiles.dnat_ruleset(p['iface'], p['exit'], p['wg_ports'], p['public'])
        self.assertNotRegex(rules, r'dport (22|8006|8470|8471)\b')
        # the controller in the guest calls its own exit at the guest's address: the host's forwards match its public interface only
        ctl = made['tasks'][0]['params'] if made['tasks'][0]['type'] == 'edge-controller' else made['tasks'][1]['params']
        self.assertEqual(ctl['nodes'], f'guest1:exit:{PVE_PUBLIC}:10.10.10.20')
        self.assertEqual([t['params'].get('node') for t in made['tasks'] if t['type'] == 'edge-enrol'], ['nas'])
        conf = made['tasks'][-1]['params']
        self.assertEqual(conf['endpoints'], f'guest1={PVE_PUBLIC}')

    def test_a_new_debian_guest_comes_first_and_alone(self):
        a = self.answers(exits=[{'via': {'pve': 'pve', 'new': {'kind': 'lxc', 'hostname': 'exit9', 'ip': '10.10.10.30/24', 'gateway': '10.10.10.1'}}}],
                         sites=[], resource=None)
        made = ed.plan_tasks(self.conn, a)
        self.assertEqual(made['stage'], 'guests')
        self.assertEqual([(t['type'], t['host']) for t in made['tasks']], [('pve-ct', 'pve')])
        self.assertIn('debian-13', made['tasks'][0]['params']['template'])
        vm = ed.plan_tasks(self.conn, self.answers(exits=[{'via': {'pve': 'pve', 'new': {'kind': 'vm', 'hostname': 'exit9'}}}], sites=[], resource=None))
        self.assertEqual((vm['tasks'][0]['type'], vm['tasks'][0]['params']['image']), ('pve-vm', 'debian13'))
        changes.normalize({'name': 'x', 'tasks': made['tasks'] + vm['tasks']})

    def test_a_resource_on_several_exits_each_with_its_role(self):
        both = self.answers(exits=[{'host': 'exit1'}, {'host': 'exit2'}],
                            resource={'name': 'files', 'domain': 'files.example.org', 'site': 'nas', 'address': '192.168.1.10', 'port': 443,
                                      'rule': 'public', 'exits': [{'exit': 'exit2', 'role': 'active'}, {'exit': 'exit1', 'role': 'active'}]})
        made = ed.plan_tasks(self.conn, both)
        conf = next(t['params'] for t in made['tasks'] if t['type'] == 'edge-configure')
        self.assertEqual(conf['exits'], 'exit2:active exit1:active')
        self.assertEqual({(t['type'], t['host']) for t in made['followup']},
                         {('edge-cert', 'exit1'), ('edge-route', 'exit1'), ('edge-cert', 'exit2'), ('edge-route', 'exit2')})
        plain = self.answers(exits=[{'host': 'exit1'}, {'host': 'exit2'}])
        conf = next(t['params'] for t in ed.plan_tasks(self.conn, plain)['tasks'] if t['type'] == 'edge-configure')
        self.assertEqual(conf['exits'], 'exit1:active exit2:active', 'none picked: every exit here, active')

    def test_answers_that_cannot_be_planned_say_why(self):
        for bad, why in (({'exits': [{'host': 'nas'}]}, 'no public IPv4'),
                         ({'exits': [{'host': 'web'}]}, 'tcp/443 is in use'),
                         ({'controller': {'host': 'exit1', 'domain': 'not a name'}}, 'domain'),
                         ({'resource': {'name': 'files', 'domain': 'files.example.org', 'site': 'nas', 'address': '192.168.1.11', 'port': 443}}, 'allow list'),
                         ({'exits': [{'host': 'exit1', 'standby_of': 'nowhere'}]}, 'standby'),
                         ({'resource': {'name': 'files', 'domain': 'files.example.org', 'exits': [{'exit': 'exit9'}]}}, 'exits here'),
                         ({'resource': {'name': 'files', 'domain': 'files.example.org', 'exits': [{'exit': 'exit1', 'role': 'standby'}]}}, 'active exit'),
                         ({'resource': {'name': 'files', 'domain': 'files.example.org', 'exits': [{'exit': 'exit1', 'role': 'spare'}]}}, 'active, standby or drain'),
                         ({'resource': {'name': 'files', 'domain': 'files.example.org', 'exits': []}}, 'active exit'),
                         ({'controller': {'host': 'ghost', 'domain': 'edge.example.net'}}, 'not a scanned host')):
            with self.assertRaises(ed.DeployError, msg=bad) as cm:
                ed.plan_tasks(self.conn, self.answers(**bad))
            self.assertIn(why, str(cm.exception))

    def test_removal_takes_every_part_away_after_a_backup_and_keeps_it(self):
        ec.ensure_key(self.db, self.conn)
        a = self.answers(exits=[{'host': 'exit1'}, {'host': 'guest1', 'via': {'pve': 'pve', 'iface': 'vmbr0'}}], resource=None)
        ed.stage(self.conn, a, 'gabe', db=self.db)
        ec.pin_deployed(self.conn, 'https://edge.example.net:8470', 'a' * 64, 'b' * 64, 'system', host='exit1')
        tasks = ed.removal_tasks(self.conn)
        seq = [(t['type'], t['host'], t['params'].get('state')) for t in tasks]
        self.assertEqual(seq[0][0], 'edge-backup')
        self.assertEqual(seq[-1][0], 'edge-forget')
        self.assertIn(('edge-exit', 'guest1', 'absent'), seq)
        self.assertIn(('edge-site', 'nas', 'absent'), seq)
        self.assertIn(('edge-dnat', 'pve', 'absent'), seq)
        self.assertIn(('edge-controller', 'exit1', 'absent'), seq)
        self.assertLess(seq.index(('edge-admin-link', 'nas', 'absent')), seq.index(('edge-controller', 'exit1', 'absent')))
        self.assertIn('edge-exit-purge', [t['type'] for t in tasks])
        got = ed.stage(self.conn, None, 'gabe', remove=True)
        self.assertEqual(changes.get_plan(self.conn, got['plan_id'])['name'], 'Edge: remove')

    def test_moving_the_controller_is_refused_with_the_way(self):
        ec.pin_deployed(self.conn, 'https://edge.example.net:8470', 'a' * 64, 'b' * 64, 'system', host='exit1')
        with self.assertRaises(ed.DeployError) as cm:
            ed.plan_tasks(self.conn, self.answers(controller={'host': 'exit2', 'domain': 'edge.example.net'}))
        self.assertIn('restore its backup', str(cm.exception))


    def test_an_adopted_install_gets_nodes_and_its_own_container_is_left_alone(self):
        row = {'url': 'https://edge.home.example:8470', 'controller': 'a' * 64, 'tls_sha256': 'b' * 64, 'how': 'adopted', 'client': 'main',
               'host': None, 'pinned_at': 1, 'pinned_by': 'gabe', 'nodes_hosts': {}, 'cert_offered': None}
        ec._save(self.conn, row, 'gabe')
        made = ed.plan_tasks(self.conn, self.answers(controller={'host': 'exit1'}))
        types = [(t['type'], t['host']) for t in made['tasks']]
        self.assertNotIn('edge-controller', [t for t, _ in types])
        self.assertEqual([t['params']['node'] for t in made['tasks'] if t['type'] == 'edge-enrol'], ['exit1', 'exit2', 'nas'])
        self.assertEqual({t['params']['url'] for t in made['tasks'] if t['type'] in ('edge-exit', 'edge-site')}, {'https://edge.home.example:8470'})
        self.assertIn('installed by hand and adopted', ' '.join(made['notes']))
        ed.stage(self.conn, self.answers(controller={}), 'gabe', db=self.db)
        self.assertNotIn('edge-controller', [t['type'] for t in ed.removal_tasks(self.conn)])


class ControllerCompose(unittest.TestCase):
    def test_the_step_writes_what_docker_compose_edge_yml_runs(self):
        ref = yaml.safe_load((ROOT / 'docker-compose.edge.yml').read_text())
        mine = yaml.safe_load(composefiles.controller_compose('edge.example.net', '0.0.0.0', 8470, 'r/edge:1', 'r/proxy:1', '', 'r/site:1'))
        self.assertEqual(set(mine['services']), set(ref['services']))
        self.assertEqual(set(mine['volumes']), {v.removeprefix('sf-edge-') for v in ref['volumes']})
        for key in ('command', 'cap_add', 'group_add', 'user', 'depends_on'):
            self.assertEqual(mine['services']['link'].get(key), ref['services']['link'].get(key), key)
        self.assertEqual(mine['services']['link']['environment'], ref['services']['link']['environment'])
        # the link publishes only the LAN's nameserver (the hidden primary, 53), on a private address; nothing publishes the API
        # to nodes: only the page's port, on the bind address
        self.assertEqual(mine['services']['link']['ports'], ['127.0.0.1:53:5300/udp', '127.0.0.1:53:5300/tcp'])
        self.assertEqual(ref['services']['link']['ports'], ['${STORAGEFORGE_EDGE_DNS_BIND:-127.0.0.1}:53:5300/udp', '${STORAGEFORGE_EDGE_DNS_BIND:-127.0.0.1}:53:5300/tcp'])
        for key in ('image', 'network_mode', 'user', 'entrypoint', 'command', 'depends_on', 'read_only'):
            self.assertEqual(mine['services']['dns'].get(key), ref['services']['dns'].get(key), key)
        self.assertNotIn('ports', mine['services']['dns'])
        self.assertEqual(composefiles.DNS_IMAGE, dnsprimary.IMAGE)
        for bad_dns in ('203.0.113.9', '8.8.8.8', '0.0.0.0'):
            with self.assertRaises(ValueError):
                composefiles.controller_compose('edge.example.net', '0.0.0.0', 8470, 'r/edge:1', 'r/proxy:1', '', 'r/site:1', dns_bind=bad_dns)
        lan = yaml.safe_load(composefiles.controller_compose('edge.example.net', '0.0.0.0', 8470, 'r/edge:1', 'r/proxy:1', '', 'r/site:1',
                                                             dns_bind='192.168.1.5'))
        self.assertEqual(lan['services']['link']['ports'], ['192.168.1.5:53:5300/udp', '192.168.1.5:53:5300/tcp'])
        old = yaml.safe_load(composefiles.controller_compose('edge.example.net', '0.0.0.0', 8470, 'r/edge:1', 'r/proxy:1'))
        self.assertNotIn('link', old['services'], 'without the link\'s image, no link: nodes use the URL as before')
        self.assertEqual(mine['services']['authelia']['image'], ref['services']['authelia']['image'])
        for name, svc in ref['services'].items():
            self.assertEqual(mine['services'][name]['deploy'], svc['deploy'], name)
            self.assertEqual(mine['services'][name].get('cap_drop'), svc.get('cap_drop'), name)
        self.assertEqual(mine['services']['proxy']['ports'], ['0.0.0.0:8470:8443'])
        self.assertEqual(set(mine['services']['edge']['environment']) - {'STORAGEFORGE_EDGE_DOMAIN', 'STORAGEFORGE_EDGE_PORT', 'STORAGEFORGE_EDGE_TLS_NAMES'},
                         set(ref['services']['edge']['environment']) - {'STORAGEFORGE_EDGE_DOMAIN', 'STORAGEFORGE_EDGE_PORT', 'STORAGEFORGE_EDGE_TLS_NAMES'})
        for bad in (('not a name!', '0.0.0.0', 8470), ('edge.example.net', 'nowhere', 8470), ('edge.example.net', '0.0.0.0', 22)):
            with self.assertRaises(ValueError):
                composefiles.controller_compose(*bad, 'r/edge:1', 'r/proxy:1')


@unittest.skipUnless(shutil.which('bash'), 'needs bash')
class ControllerScript(unittest.TestCase):
    """t_edge_controller against a stand-in docker in a temporary folder: the compose file, the trust, the network, the local node's
    token in a file only root reads, and the line the controller pins from."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ('bin', 'secrets', 'ctl', 'fake', 'sys'):
            (self.d / name).mkdir()
        for tool in ('cat', 'chmod', 'mkdir', 'mv', 'rm', 'tr', 'grep', 'sleep', 'env', 'base64', 'printf', 'seq', 'touch'):
            src = shutil.which(tool)
            if src:
                (self.d / 'sys' / tool).symlink_to(src)
        fake = self.d / 'fake'
        (self.d / 'bin' / 'docker').write_text(f'''#!/bin/bash
echo "docker $*" >>{fake}/calls
case "$1 $2" in
  "compose version") exit 0 ;;
  "ps -q") exit 0 ;;
  compose*) case " $* " in
      *" up "*) touch {fake}/running ;;
      *" down "*) rm -f {fake}/running ;;
      *" healthcheck "*) [ -e {fake}/running ] ;;
      *" admin trust "*) cat >{fake}/trusted; echo "main is trusted, key abcd" ;;
      *" ident "*) [ -e {fake}/net ] && p=53311 || p=; echo "EDGE-IDENT fingerprint={'a' * 64} tls={'b' * 64} port=$p" ;;
      *" net create "*) touch {fake}/net ;;
      *" node-token "*) [ -e {fake}/enrolled ] || echo "sfe1.TOKENTOKENTOKENTOKENTOKENTOKENTOKENTOKENTOK.{'a' * 64}" ;;
      *" exec "*) exit 0 ;;
    esac ;;
esac
''')
        (self.d / 'bin' / 'docker').chmod(0o755)

    def run_step(self, apply, *args):
        from test_tunnel_exposure import HARNESS
        call = 't_edge_controller ' + ' '.join(f"'{a}'" for a in args)
        env = {'PATH': f'{self.d}/bin:{self.d}/sys', 'SF_SECRET_DIR': str(self.d / 'secrets'), 'SF_EDGE_DIR': str(self.d / 'ctl'),
               'SF_EDGE_WAIT': '0', 'HOME': str(self.d)}
        script = HARNESS + f'APPLY={int(apply)}\n' + steps_tunnels.BASH + steps_edgectl.BASH + '\n' + call + '\nexit $((PROBLEMS > 0))\n'
        got = subprocess.run([shutil.which('bash'), '-c', script], capture_output=True, text=True, timeout=60, env=env)
        return got.returncode, got.stdout + got.stderr

    def args(self, state='present'):
        compose = composefiles.controller_compose('edge.example.net', '0.0.0.0', 8470, 'r/edge:1', 'r/proxy:1')
        key = base64.b64encode(b'{"ed":"x","pq":"y"}').decode()
        return ('edge.example.net', '0.0.0.0', '8470', 'https://edge.example.net:8470', '53311', 'exit1:exit', state,
                base64.b64encode(compose.encode()).decode(), key)

    def test_it_runs_trusts_makes_the_network_and_the_local_token_and_says_what_to_pin(self):
        code, out = self.run_step(False, *self.args())
        self.assertIn('would: run the edge controller', out)
        self.assertFalse((self.d / 'fake' / 'running').exists())
        code, out = self.run_step(True, *self.args())
        self.assertEqual(code, 0, out)
        self.assertEqual(stat.S_IMODE((self.d / 'ctl' / 'compose.yml').stat().st_mode), 0o600)
        self.assertEqual((self.d / 'fake' / 'trusted').read_text(), '{"ed":"x","pq":"y"}')
        tok = self.d / 'secrets' / 'edge-token-exit1'
        self.assertEqual(stat.S_IMODE(tok.stat().st_mode), 0o600)
        self.assertTrue(tok.read_text().startswith('sfe1.'))
        self.assertNotIn('sfe1.', out)
        self.assertIn('net create --port 53311', (self.d / 'fake' / 'calls').read_text())
        m = steps_edgectl.PIN.search(out)
        self.assertEqual((m[1], m[2], m[4]), ('https://edge.example.net:8470', 'a' * 64, '53311'))
        (self.d / 'fake' / 'enrolled').touch()
        code, out = self.run_step(True, *self.args())
        self.assertEqual(code, 0, out)
        self.assertEqual((self.d / 'fake' / 'calls').read_text().count(' up '), 1, 'a rerun with it running changes nothing')
        self.assertIn('exit exit1 is enrolled already', out)

    def test_absent_stops_it_and_keeps_the_volumes(self):
        self.run_step(True, *self.args())
        code, out = self.run_step(True, *self.args('absent'))
        self.assertEqual(code, 0, out)
        self.assertFalse((self.d / 'ctl' / 'compose.yml').exists())
        self.assertNotIn('volume rm', (self.d / 'fake' / 'calls').read_text())

    def test_the_pin_line_is_taken_by_the_controller(self):
        out = f'ok: x\nEDGE-CONTROLLER-PIN url=https://edge.example.net:8470 EDGE-IDENT fingerprint={"a" * 64} tls={"b" * 64} port=53311\n'
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        db = dbfactory.make(self, tmp / 'x.db')
        c = db.connect()
        self.addCleanup(c.close)
        db.migrate(c)
        steps_edgectl._on_ctl_output(db, 'exit1', [], out)
        row = ec.get(c)
        self.assertEqual((row['how'], row['host'], row['controller'], row['network_port']), ('deployed', 'exit1', 'a' * 64, 53311))


class InTheController(Base):
    """edge-enrol and edge-configure against a real edge controller in this process."""

    def setUp(self):
        super().setUp()
        self.e = Edge()
        self.addCleanup(self.e.close)
        from test_edge_connection import through
        p = mock.patch.object(ec, 'SEND', through(self.e))
        p.start()
        self.addCleanup(p.stop)
        public = ec.ensure_key(self.db, self.conn)
        with self.e.ctl.connect() as c:
            admin.trust(self.e.ctl, c, 'main', public, 'cli')
        ec.pin_deployed(self.conn, 'https://edge.example.net:8470', self.e.ctl.fingerprint, self.e.ctl.tls_fingerprint, 'system', host='exit1')

    def step(self, kind, params, mode='apply'):
        out = []
        rc = changes.CONTROLLER[kind](self.db, self.conn, {'id': 1, 'name': 'Edge: set up'}, {'id': 1, 'type': kind, 'host': 'edge:controller', 'params': params},
                                      mode, 'gabe', out)
        return rc, ''.join(out)

    def test_a_token_goes_into_the_vault_for_its_host_only(self):
        rc, out = self.step('edge-enrol', {'node': 'nas', 'kind': 'site', 'allow': '192.168.1.10:443', 'secret': 'edge-token-nas', 'target': 'nas'}, 'report')
        self.assertIn('would: ask', out)
        rc, out = self.step('edge-enrol', {'node': 'nas', 'kind': 'site', 'allow': '192.168.1.10:443', 'secret': 'edge-token-nas', 'target': 'nas'})
        self.assertEqual(rc, 0, out)
        self.assertNotIn('sfe1.', out)
        with vault.Vault(self.db, self.conn).unlock() as v:
            self.assertTrue(v.credential('edge-token-nas', host='nas', step='edge-site')['password'].startswith('sfe1.'))
            with self.assertRaises(vault.VaultError):
                v.credential('edge-token-nas', host='exit2', step='edge-site')
        rc, out = self.step('edge-enrol', {'node': 'exit2', 'kind': 'exit', 'allow': '', 'secret': 'edge-token-exit2', 'target': 'exit2'})
        self.assertEqual(rc, 0, out)
        self.e.join('exit2')
        rc, out = self.step('edge-enrol', {'node': 'exit2', 'kind': 'exit', 'allow': '', 'secret': 'edge-token-exit2', 'target': 'exit2'})
        self.assertIn('enrolled already', out)
        self.assertIn(('admin:main', 'plan-apply', 'ok'), self.e.audit())

    def test_the_exits_address_and_the_first_resource(self):
        self.step('edge-enrol', {'node': 'nas', 'kind': 'site', 'allow': '192.168.1.10:443', 'secret': 'edge-token-nas', 'target': 'nas'})
        self.e.join('exit1')
        params = {'endpoints': f'exit1={PUBLIC}', 'resource': 'files', 'domain': 'files.example.org', 'protocol': 'https', 'exit': 'exit1', 'standby': '',
                  'site': 'nas', 'address': '192.168.1.10', 'port': '443', 'rule': 'public', 'sources': '', 'wait': '1'}
        rc, out = self.step('edge-configure', params)
        self.assertEqual(rc, 0, out)
        res = {r['name']: r for r in ec.refresh(self.db, self.conn)['resources']}
        self.assertEqual((res['files']['exit'], res['files']['public']), ('exit1', True))
        rc, out = self.step('edge-configure', params)
        self.assertEqual(rc, 0, out)
        self.assertIn('(already)', out)

    def test_the_first_resource_on_several_exits(self):
        self.e.join('exit1')
        self.e.join('exit2')
        params = {'endpoints': f'exit1={PUBLIC}', 'resource': 'files', 'domain': 'files.example.org', 'protocol': 'https',
                  'exits': 'exit1:active exit2:standby', 'rule': 'none', 'wait': '1'}
        rc, out = self.step('edge-configure', params)
        self.assertEqual(rc, 0, out)
        self.assertIn('served from exits: active exit1; standby exit2', out)
        res = {r['name']: r for r in ec.refresh(self.db, self.conn)['resources']}
        self.assertEqual(res['files']['exits'], [{'exit': 'exit1', 'role': 'active'}, {'exit': 'exit2', 'role': 'standby'}])
        self.assertEqual(steps_edgectl.resource_exits({'exits': 'exit1 exit2:drain bad:role exit1:standby'}),
                         [{'exit': 'exit1', 'role': 'active'}, {'exit': 'exit2', 'role': 'drain'}])
        self.assertEqual(steps_edgectl.resource_exits({'exit': 'exit1', 'standby': 'exit2'}),
                         [{'exit': 'exit1', 'role': 'active'}, {'exit': 'exit2', 'role': 'standby'}], 'a plan saved before several exits')

    def test_exits_that_do_not_join_stop_the_plan(self):
        rc, out = self.step('edge-configure', {'endpoints': f'exit1={PUBLIC}', 'resource': '', 'wait': '0'})
        self.assertEqual(rc, 1)
        self.assertIn('did not join', out)

    def test_a_backup_before_a_removal_and_then_it_is_forgotten(self):
        rc, out = self.step('edge-backup', {})
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(list((self.tmp / 'backups' / 'edge').glob('edge-*.age'))), 1)
        rc, out = self.step('edge-forget', {})
        self.assertEqual(rc, 0, out)
        self.assertIsNone(ec.get(self.conn))
        self.assertEqual(len(list((self.tmp / 'backups' / 'edge').glob('edge-*.age'))), 1, 'the backups stay')


if __name__ == '__main__':
    unittest.main()
