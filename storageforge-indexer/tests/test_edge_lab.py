"""The half of lab tier 30 (tests/lab/tiers_edge.py) that runs without hardware: the tier loads, is registered the way the others are,
has a check for each thing phase 8 of the spec asks the lab to show, and with no edge-hardware.json skips every check with the reason
instead of passing any. Whether the edge does what the tier asks on real hardware is the lab's part, and that part has not run."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    """tiers_edge imports the lab's helpers, which read SFLAB_STATE when they load. An empty directory is all they need here."""
    os.environ.setdefault('SFLAB_STATE', tempfile.mkdtemp(prefix='sf-edge-lab-'))
    for p in (str(ROOT / 'examples' / 'lab'), str(ROOT / 'tests' / 'lab')):
        if p not in sys.path:
            sys.path.insert(0, p)
    import tiers_edge
    return tiers_edge


class Results:
    def __init__(self):
        self.rows = []

    def add(self, check, vm, ok, note='', detail=''):
        self.rows.append((check, vm, ok, note))

    def check(self, check, vm, fn):
        raise AssertionError(f'{check} ran without hardware')


class Tier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tier = load()
        cls.text = (ROOT / 'tests' / 'lab' / 'tiers_edge.py').read_text()

    def test_the_tier_is_registered_the_way_the_others_are(self):
        tiers = (ROOT / 'tests' / 'lab' / 'tiers.py').read_text()
        self.assertIn("30: 'The edge, on the operator\\'s own hardware'", tiers)
        self.assertIn('tiers_edge.tier30(r)', tiers)
        self.assertRegex((ROOT / 'examples' / 'lab' / 'lab.sh').read_text(), r'for t in [0-9 ]* 30[ ;]', 'lab.sh test-all runs it')
        self.assertIn('NOT RUN', self.text)

    def test_it_has_a_check_for_each_thing_phase_8_asks_the_lab_to_show(self):
        for check in self.tier.CHECKS:
            self.assertTrue(f"r.check('{check}'" in self.text or f"r.add('{check}'" in self.text, check)
        for wanted in ('edge-new-guest', 'edge-forwards', 'edge-acme-staging', 'edge-phone', 'edge-exit-taken', 'edge-main-down', 'edge-ctl-down', 'edge-remove'):
            self.assertIn(wanted, self.tier.CHECKS)
        self.assertIn('acme-staging-v02.api.letsencrypt.org', self.tier.STAGING, 'only the staging directory: a run spends no real rate limit')

    def test_without_the_hardware_file_every_check_is_a_skip_with_the_reason(self):
        r = Results()
        self.tier.tier30(r)
        self.assertEqual([x[0] for x in r.rows], list(self.tier.CHECKS))
        self.assertTrue(all(x[2] is None and 'edge-hardware.json' in x[3] for x in r.rows), r.rows)


if __name__ == '__main__':
    unittest.main()
