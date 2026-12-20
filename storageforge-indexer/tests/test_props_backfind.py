"""Random tests of BACKFIND's redaction on the host (backfind.REDACT, BK-11): a secret built from every piece of shell syntax
test_props_scripts uses, written where hand-made backups put one (an inline NAME=value, an option's value in both forms, a URL's password,
a quoted sh -c command, an env file, a unit's Environment, a borgmatic, resticprofile or Kopia config), quoted as the shell, systemd, YAML or
JSON would need it. None of it comes out of the host."""
try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import shlex
import subprocess
import unittest

from props import HAVE, example, given, settings, st, scaled
from storageforge_index import backfind
from test_props_scripts import PIECES

# a secret is one line; Z9 marks it, and no template holds Z9
secret = st.lists(st.sampled_from([p for p in PIECES if '\n' not in p and ' ' not in p and '\x85' not in p] + ['x', 'Q', '@', ':']),
                  min_size=1, max_size=8).map(lambda xs: 'Z9' + ''.join(xs))


def redact(mode: str, lines: list[str]) -> str:
    return subprocess.run(['awk', '-v', f'm={mode}', backfind.REDACT], input='\n'.join(lines) + '\n', capture_output=True, text=True, timeout=30,
                          check=True).stdout


def dq(s: str) -> str:
    """s in double quotes, as the shell reads them."""
    return '"' + ''.join('\\' + c if c in '"\\$`' else c for c in s) + '"'


@unittest.skipUnless(HAVE, 'needs hypothesis (pip install hypothesis; CI has it)')
class NoSecretLeaves(unittest.TestCase):
    @settings(max_examples=scaled(25, 1000), deadline=None)
    @given(secret)
    @example('Z9"')        # found by this test: a JSON escape ended the config value early, and the rest of the URL lost its @
    @example('Z9\\%s')     # found by this test: cron reads only \% as an escape, so \\% cut the line inside the URL
    def test_a_secret_in_any_place_is_hidden(self, s):
        q = shlex.quote(s)
        commands = [f'RESTIC_PASSWORD={q} restic -r /srv/r backup /d', f'BORG_PASSPHRASE={dq(s)} borg create /b::x /d',
                    f'restic --password {q} backup /d', f'restic --password={q} backup /d', f'kopia repository connect s3 --secret-access-key {q}',
                    'restic -r ' + shlex.quote(f'rest:https://u:{s}@h/r') + ' backup /d',
                    f'echo {q} | borg create /b::x /d', f'restic backup /d <<< {q}', f'sshpass -p {q} borg create ssh://u@h/./r::x /d']
        commands.append('sh -c ' + shlex.quote(commands[2]))
        commands.append('bash -c ' + dq(commands[0]))
        out = redact('cron', ['0 3 * * * root ' + c.replace('%', '\\%') for c in commands]) + redact('sh', commands)
        out += redact('env', [f'RESTIC_PASSWORD={q}', f'export B2_ACCOUNT_KEY={dq(s)}'])
        out += redact('unit', [f'Environment={dq("RESTIC_PASSWORD=" + s)}', f'ExecStart=/usr/bin/restic --password {q} backup /d'])
        out += redact('borgmatic', ['repositories:', '    - /srv/b', f'encryption_passphrase: {json.dumps(s)}', f'encryption_passcommand: {json.dumps("echo " + s)}'])
        out += redact('resticprofile', ['default:', '  env:', f'    RESTIC_PASSWORD: {json.dumps(s)}', f'  repository: {json.dumps("rest:https://u:" + s + "@h/")}'])
        out += redact('kopia', ['{', '  "storage": {', '    "config": {', f'      "secretAccessKey": {json.dumps(s)},', f'      "password": {json.dumps(s)}', '    }', '  }', '}'])
        self.assertNotIn('Z9', out, out)
        self.assertIn('/srv/b', out)


if __name__ == '__main__':
    unittest.main()
