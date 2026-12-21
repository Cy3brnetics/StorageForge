"""The standalone edge controller's own set-up (the SF Edge design, phase 7): the deploy-kit plan takes the wizard's questions and
gives each host its files (a setup script with the node's one-time token, a compose file, and for an exit in a guest behind a
Proxmox VE host's one public address the nftables lines); nothing is made before it is applied; the plan's record keeps no token; the
prose names no product (identifiers such as image and variable names are not prose); and the command line gives the same files."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import contextlib
import io
import json
import re
import unittest

from storageforge_edge import cli, composefiles, edgesites, plans

from edgefake import Edge

ALL = ('view', 'change', 'settings', 'audit')
PRODUCT = re.compile(r'storage\s*-?\s*forge|sf\s*-?\s*edge|sf\s*-?\s*proxy|sfedge', re.I)
ANSWERS = {'url': 'https://edge.example.net:8470',
           'exits': [{'name': 'exit1', 'address': '203.0.113.7', 'devices_port': 51900,
                      'proxmox': {'iface': 'vmbr0', 'public': '203.0.113.7', 'guest': '10.10.10.20'}},
                     {'name': 'exit2'}],
           'sites': [{'name': 'home', 'allow': ['192.168.1.10:443', '192.168.1.20:53/udp']}]}


def prose(text: str) -> str:
    """The lines a person reads: comments and plain sentences, not the identifiers in commands and compose keys."""
    return '\n'.join(l for l in text.splitlines() if l.lstrip().startswith('#') or ' ' in l.strip() and not re.search(r'[=:{}$/]', l))


class Kit(unittest.TestCase):
    def setUp(self):
        self.e = Edge()
        self.addCleanup(self.e.close)

    def make(self, answers):
        with self.e.ctl.connect() as c:
            return plans.make(self.e.ctl, c, 'deploy-kit', answers, 'authelia:alice', ALL)

    def test_the_plan_makes_nothing_until_applied(self):
        made = self.make(ANSWERS)
        objs = [ch['object'] for ch in made['changes']]
        self.assertEqual(objs, ['node:exit1', 'node:exit2', 'site:home', 'net:edge'])
        with self.e.ctl.connect() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM edge_tokens').fetchone()[0], 0)
            self.assertEqual(c.execute('SELECT count(*) FROM edge_sites').fetchone()[0], 0)

    def test_applied_each_host_has_its_files_and_the_record_no_token(self):
        made = self.make(ANSWERS)
        with self.e.ctl.connect() as c:
            done = plans.apply(self.e.ctl, c, made['id'], 'authelia:alice', ALL)
        kit = done['shown_once']['kit']
        self.assertEqual(sorted(kit), ['exit exit1', 'exit exit2', 'site home'])
        self.assertEqual(sorted(kit['exit exit1']), ['compose.yml', 'next.txt', 'nftables.nft', 'setup.sh'])
        self.assertNotIn('nftables.nft', kit['exit exit2'])
        tokens = [re.search(r'sfe1\.\S+', f['setup.sh'])[0] for f in kit.values()]
        self.assertEqual(len(set(tokens)), 3)
        for f in kit.values():
            self.assertIn('umask 077', f['setup.sh'])
            self.assertIn('docker compose up -d', f['setup.sh'])
            self.assertNotIn('sfe1.', f['compose.yml'])
        nft = kit['exit exit1']['nftables.nft']
        self.assertIn('10.10.10.20', nft)
        self.assertIn('51900', nft)
        for never in composefiles.NEVER:
            self.assertNotRegex(nft, rf'dport (\{{[^}}]*\b{never}\b|{never}\b)')
        with self.e.ctl.connect() as c:
            record = json.dumps([list(r) for r in c.execute('SELECT * FROM edge_plans').fetchall()])
        for t in tokens:
            self.assertNotIn(t, record)
            self.assertNotIn(t, json.dumps(self.e.audit()))
        with self.e.ctl.connect() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM edge_tokens').fetchone()[0], 3)
            self.assertEqual(edgesites.get(c, 'home')['allowed'], ['192.168.1.10:443/tcp', '192.168.1.20:53/udp'])
        for host, files in kit.items():
            for name, text in files.items():
                self.assertEqual(PRODUCT.findall(prose(text)), [], f'{host} {name}')

    def test_a_nameserver_exit_publishes_53_and_its_proxmox_host_forwards_it(self):
        answers = json.loads(json.dumps(ANSWERS))
        answers['exits'][0]['dns'] = True
        made = self.make(answers)
        self.assertIn('nameserver', made['changes'][0]['after'])
        self.assertIn('53 (udp and tcp)', made['changes'][0]['after']['forwards on the Proxmox VE host'])
        with self.e.ctl.connect() as c:
            kit = plans.apply(self.e.ctl, c, made['id'], 'authelia:alice', ALL)['shown_once']['kit']
        self.assertIn('53:5300/udp', kit['exit exit1']['compose.yml'])
        self.assertIn('53:5300/tcp', kit['exit exit1']['compose.yml'])
        self.assertNotIn('5300', kit['exit exit2']['compose.yml'], 'only the exit marked a nameserver')
        nft = kit['exit exit1']['nftables.nft']
        self.assertRegex(nft, r'udp dport 53\b')
        self.assertRegex(nft, r'tcp dport 53\b')
        for never in composefiles.NEVER:
            self.assertNotRegex(nft, rf'dport (\{{[^}}]*\b{never}\b|{never}\b)')

    def test_wrong_answers_are_refused_with_a_reason(self):
        for bad in ({'url': 'http://edge.example.net', 'exits': [{'name': 'x'}]},
                    {**ANSWERS, 'exits': [{'name': 'exit1'}, {'name': 'exit1'}]},
                    {**ANSWERS, 'exits': [{'name': 'Exit 2'}]},
                    {**ANSWERS, 'exits': [{'name': 'exit1', 'proxmox': {'iface': 'vmbr0', 'public': '203.0.113.7', 'guest': 'not-an-address'}}]},
                    {**ANSWERS, 'sites': [{'name': 'home', 'allow': ['nas.lan:443']}]},
                    {'url': ANSWERS['url'], 'exits': [], 'sites': []}):
            with self.assertRaises(plans.PlanError, msg=json.dumps(bad)):
                self.make(bad)

    def test_an_enrolled_node_is_not_in_a_kit_again(self):
        self.e.join('exit1')
        with self.assertRaises(plans.PlanError) as cm:
            self.make(ANSWERS)
        self.assertIn('enrolled', str(cm.exception))

    def test_the_command_line_gives_the_same_files(self):
        path = self.e.root / 'answers.json'
        path.write_text(json.dumps({**ANSWERS, 'exits': ANSWERS['exits'][:1], 'sites': []}))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(['--data', str(self.e.root / 'ctl'), 'kit', '--answers', str(path), '--apply'])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn('# setup.sh', out.getvalue())
        self.assertIn('sfe1.', out.getvalue())
        self.assertIn('nftables.nft', out.getvalue())


class SetUpTab(unittest.TestCase):
    def test_the_page_has_the_tab_for_those_who_may_change(self):
        e = Edge()
        self.addCleanup(e.close)
        page = e.browser('alice', 'admin').get('/').get_data(as_text=True)
        self.assertIn('data-tab="setup"', page)
        self.assertIn('id="kitform"', page)
        self.assertIn('id="shownkit"', page)
        js = e.browser('alice', 'admin').get('/edge.js').get_data(as_text=True)
        self.assertIn("plan('deploy-kit'", js)


if __name__ == '__main__':
    unittest.main()
