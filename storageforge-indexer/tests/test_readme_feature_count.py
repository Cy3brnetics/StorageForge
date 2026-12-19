"""The feature count the READMEs give is the count docs/capabilities.md gives, so it can't drift as features are added.

A feature is a leaf of the capabilities tree. Built features are the leaves outside the `planned` and `lab/testing` branches, planned ones the
leaves under `planned`. When this fails, change the numbers in README.md and its four translations to the ones in the message.
"""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
READMES = ('README.md', 'README.de.md', 'README.fr.md', 'README.es.md', 'README.it.md')


def counts():
    lines = [line for line in (ROOT / 'docs' / 'capabilities.md').read_text(encoding='utf-8').splitlines() if re.match(r'^ *- ', line)]
    depth = [(len(line) - len(line.lstrip())) // 2 for line in lines]
    built = planned = 0
    top = None
    for i, (line, d) in enumerate(zip(lines, depth)):
        if d == 0:
            top = line.strip()[2:]
        if i + 1 == len(lines) or depth[i + 1] <= d:
            if top == 'planned':
                planned += 1
            elif top != 'lab/testing':
                built += 1
    return built, planned


class FeatureCount(unittest.TestCase):
    def test_every_readme_gives_the_count_of_the_capabilities_tree(self):
        built, planned = counts()
        for name in READMES:
            text = (ROOT / name).read_text(encoding='utf-8')
            with self.subTest(readme=name):
                self.assertRegex(text, rf'\*\*{built}[\s ]', f'{name}: the capabilities tree has {built} built features')
                self.assertRegex(text, rf'\b{planned}\b', f'{name}: the capabilities tree has {planned} planned features')


if __name__ == '__main__':
    unittest.main()
