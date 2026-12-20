"""The unit suite never runs as root, and never changes the machine it runs on (#32).

Why: the generated scripts (fence, sentinel, brake, agentctl, the security cleanroom, quarantine, forensics, managed tasks, the agent's
setup, the scheduler, Docker and Proxmox steps...) read their test paths (SF_SEC_ROOT, STORAGEFORGE_AGENT_SETUP_ROOT, SF_SECRET_DIR and
some sixty more) only when EUID != 0. As root they ignore them and write the real /etc, /usr/local/sbin, /var/lib/storageforge, systemd
units, sudoers and nft tables. On 2026-12-19 three root runs installed all of that on a dev container.

The choice, and why it is this one: the overrides stay root-proof in production, and the tests drop root instead.

  - A script run by root never redirects its writes because of its environment. Nothing in the generated scripts changes: an override that
    root honoured, even behind a test-only marker, would be a way to point a root tool's writes elsewhere for anyone who can set a root
    process's environment (a unit's Environment=, an env_keep in sudoers, an AcceptEnv in sshd). Dropping root keeps that impossible.
  - Run as root, the suite refuses (exit 2) unless SF_TESTS_ALLOW_ROOT=1. With it, the suite itself drops to an unprivileged user before any
    test is imported: SF_TESTS_USER (a name or uid) if set, else the user sudo came from (SUDO_UID), else the checkout's owner, else
    `nobody`. That user must be able to write the checkout (tests/ci.sh chowns it to a user of its own for the same reason). Use it only in
    a container or VM made for the tests.

  - The one test that needs root (a real chroot, listed in ROOT_TESTS) runs as root only with SF_TESTS_ROOT_ONLY=<its id>, through
    unittest (install()), and then only that test may run: any other test, or any class set-up but its own, ends the process (exit 2)
    before it starts. run.py and pytest refuse it. The Docker test stage uses it; the host check below still runs at the end.

Every way in is covered: tests/run.py calls guard() first, tests/conftest.py does for pytest, and every tests/test_*.py calls install() as
its first statement, before it imports anything else, so `unittest discover`, `python -m unittest test_x` and `python -m unittest tests.test_x`
are all covered (test_0_rootguard checks that no test module lacks it).

At the end of a run, check() compares /etc/sudoers.d, /etc/systemd/system, /usr/local/sbin, /usr/local/bin, /etc/group,
/var/cache/storageforge, root's ~/.local/share/storageforge and `nft list tables` (when this user may list them), and whether /etc/storageforge
or /var/lib/storageforge appeared, with how they were at the start, and fails the run if any changed.
"""
import atexit
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

OPT_IN = 'SF_TESTS_ALLOW_ROOT'
AS_USER = 'SF_TESTS_USER'
CHECKED_BY = 'SF_TESTS_HOST_CHECK_BY'           # set by run.py and conftest.py, who compare at the end themselves; inherited by run.py's workers
CHECKOUT = Path(__file__).resolve().parent.parent

ROOT_ONLY = 'SF_TESTS_ROOT_ONLY'
ROOT_TESTS = frozenset({                         # module.Class.test: the only tests that may run as root, one at a time
    'test_platform.ScriptHeaderTests.test_job_keys_read_the_job_folder_and_nothing_else',   # a real chroot (Docker test stage)
})


def _root_home() -> str:
    try:
        return pwd.getpwuid(0).pw_dir
    except KeyError:
        return '/root'


WATCHED = ('/etc/sudoers.d', '/etc/systemd/system', '/usr/local/sbin', '/usr/local/bin', '/etc/group', '/var/cache/storageforge',
           os.path.join(_root_home(), '.local/share/storageforge'))
APPEARS = ('/etc/storageforge', '/var/lib/storageforge', '/etc/storageforge-agent', '/var/lib/storageforge-agent')

REFUSED = f"""The unit suite does not run as root.

As root the generated scripts ignore their test paths, and install StorageForge's fence, sentinel, brake, agentctl, its sudoers line,
systemd units and nft quarantine tables on this machine for real (issue #32).

  - run it as a normal user, or
  - bash tests/ci.sh, which makes a user of its own and drops to it, or
  - {OPT_IN}=1, in a container or VM made for the tests: the suite then drops to an unprivileged user itself
    ({AS_USER}=name or uid, else the user sudo came from, else the checkout's owner, else nobody).
"""


class Refused(SystemExit):
    def __init__(self, why: str):
        super().__init__(2)
        self.why = why


def target(environ=None, checkout: Path = CHECKOUT) -> pwd.struct_passwd:
    """The unprivileged user a root run drops to."""
    environ = os.environ if environ is None else environ
    if environ.get(AS_USER):
        want = environ[AS_USER]
        try:
            who = pwd.getpwuid(int(want)) if want.isdigit() else pwd.getpwnam(want)
        except (KeyError, ValueError):
            raise Refused(f'{AS_USER}={want}: no such user')
    elif environ.get('SUDO_UID', '0').isdigit() and int(environ.get('SUDO_UID', '0')) != 0:
        who = pwd.getpwuid(int(environ['SUDO_UID']))
    elif checkout.stat().st_uid != 0:
        who = pwd.getpwuid(checkout.stat().st_uid)
    else:
        try:
            who = pwd.getpwnam('nobody')
        except KeyError:
            raise Refused(f'no user `nobody` here to drop to: name one with {AS_USER}')
    if who.pw_uid == 0:
        raise Refused(f'{who.pw_name} is root: name an unprivileged user with {AS_USER}')
    return who


def drop(who: pwd.struct_passwd, checkout: Path = CHECKOUT) -> None:
    """For good: groups, gid, then uid, real, effective and saved, so no test can take root back. Capabilities go with uid 0."""
    try:
        os.initgroups(who.pw_name, who.pw_gid)
    except OSError:
        os.setgroups([])
    os.setresgid(who.pw_gid, who.pw_gid, who.pw_gid)
    os.setresuid(who.pw_uid, who.pw_uid, who.pw_uid)
    try:
        os.setuid(0)
    except PermissionError:
        pass
    else:                                         # cannot happen after setresuid; if it ever does, nothing runs
        os._exit(3)
    for gone in ('XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS', 'MAIL'):
        os.environ.pop(gone, None)
    os.environ.update(USER=who.pw_name, LOGNAME=who.pw_name)
    if not (os.path.isdir(who.pw_dir) and os.access(who.pw_dir, os.W_OK)):
        os.environ['HOME'] = tempfile.mkdtemp(prefix='sf-tests-home-')
    else:
        os.environ['HOME'] = who.pw_dir
    if not os.access(checkout, os.W_OK):
        raise Refused(f'dropped to {who.pw_name} (uid {who.pw_uid}), who cannot write {checkout}: chown it to that user as tests/ci.sh does, '
                      f'or name another with {AS_USER}')
    print(f'rootguard: started as root with {OPT_IN}=1, running as {who.pw_name} (uid {who.pw_uid})', file=sys.stderr, flush=True)


def guard(euid=None, environ=None, dropper=None, only=None) -> None:
    """Returns at once unless this process is root. As root: refuses, or drops for good with the opt-in, or, with SF_TESTS_ROOT_ONLY
    naming a test in ROOT_TESTS and a way in that can hold the run to it (only, from install()), stays root for that one test."""
    euid = os.geteuid() if euid is None else euid
    environ = os.environ if environ is None else environ
    if euid != 0:
        return
    if environ.get(OPT_IN) == '1':
        (dropper or drop)(target(environ))
        return
    wanted = environ.get(ROOT_ONLY)
    if wanted:
        if wanted not in ROOT_TESTS:
            raise Refused(f'{ROOT_ONLY}={wanted}: not a test that may run as root (rootguard.ROOT_TESTS)')
        if only is None:
            raise Refused(f'{ROOT_ONLY} is for `python -m unittest` selecting that one test, not this runner')
        only(wanted)
        return
    raise Refused(REFUSED)


def _short(test) -> str:
    return '.'.join(test.id().split('.')[-3:])        # test_platform.X.y, also when run as tests.test_platform.X.y


def _leaves(suite):
    for t in suite:
        if t is None:
            continue
        if isinstance(t, unittest.TestSuite):
            yield from _leaves(t)
        else:
            yield t


def hold_to(allowed: str, stop=None) -> None:
    """As root, unittest may run `allowed` and nothing else: a suite holding any other test (so before any class set-up of
    another class runs), or any other test, ends the process."""
    stop = stop or (lambda why: (print(why, file=sys.stderr, flush=True), os._exit(2)))
    suite_run, case_run = unittest.TestSuite.run, unittest.TestCase.run

    def held_suite(self, result, debug=False):
        stray = sorted({t.id() for t in _leaves(self) if _short(t) != allowed})
        if stray:
            return stop(f'{ROOT_ONLY}={allowed}: as root only that test may run, and this run holds {len(stray)} other(s), '
                        f'first {stray[0]}. Select it alone (-k).')
        return suite_run(self, result, debug)

    def held_case(self, result=None):
        if _short(self) != allowed:
            return stop(f'{ROOT_ONLY}={allowed}: {self.id()} may not run as root.')
        return case_run(self, result)
    unittest.TestSuite.run, unittest.TestCase.run = held_suite, held_case
    print(f'rootguard: root, for {allowed} alone ({ROOT_ONLY})', file=sys.stderr, flush=True)


def refuse_loudly(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except Refused as r:
        print(r.why, file=sys.stderr, flush=True)
        # discovery catches every exception a module raises at import, SystemExit too, and runs the rest: nothing may run
        os._exit(2)


# ---- the host as the run found it ----------------------------------------------------------------------------------------------------

def _entry(p: str):
    st = os.lstat(p)
    link = os.readlink(p) if os.path.islink(p) else None
    return (st.st_mode, st.st_size if not os.path.isdir(p) else 0, st.st_mtime_ns, st.st_uid, link)


def _tree(root: str) -> dict:
    """Every path under root, with its mode, size, mtime, owner and link. A folder this user may not list is still there by its own
    mtime, which moves when anything is added to it or taken away (/etc/sudoers.d is 0750 root)."""
    out = {}
    if not os.path.lexists(root):
        return {root: None}
    out[root] = _entry(root)
    if os.path.isdir(root) and not os.path.islink(root):
        for d, dirs, files in os.walk(root, onerror=lambda e: None):
            for n in dirs + files:
                p = os.path.join(d, n)
                try:
                    out[p] = _entry(p)
                except OSError:
                    out[p] = 'unreadable'
    return out


def nft_tables(nft=None):
    """`nft list tables` as a set of lines, or None where this user may not list them (or there is no nft)."""
    nft = nft or shutil.which('nft')
    if not nft:
        return None
    try:
        r = subprocess.run([nft, 'list', 'tables'], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return {line.strip() for line in r.stdout.splitlines() if line.strip()}


def snapshot(watched=WATCHED, appears=APPEARS, nft=None) -> dict:
    tree = {}
    for w in watched:
        tree.update(_tree(w))
    return {'tree': tree, 'appears': {a: os.path.lexists(a) for a in appears}, 'nft': nft_tables(nft)}


def changes(before: dict, after: dict) -> list[str]:
    """What changed on the host, one line each; empty when nothing did."""
    out = []
    b, a = before['tree'], after['tree']
    for p in sorted(set(b) | set(a)):
        if p not in b or (b[p] is None and a.get(p) is not None):
            out.append(f'added    {p}')
        elif p not in a or (a[p] is None and b[p] is not None):
            out.append(f'removed  {p}')
        elif b[p] != a[p]:
            out.append(f'changed  {p}')
    for p, was in before['appears'].items():
        if not was and after['appears'].get(p):
            out.append(f'appeared {p}')
    if before['nft'] is not None and after['nft'] is not None:
        out += [f'nft      {t} loaded' for t in sorted(after['nft'] - before['nft'])]
        out += [f'nft      {t} gone' for t in sorted(before['nft'] - after['nft'])]
    return out


def report(found: list[str]) -> str:
    return ('\n' + '!' * 100 + '\nTHE TEST RUN CHANGED THIS MACHINE (#32): a test wrote past its temporary folder.\n'
            + ''.join(f'  {line}\n' for line in found)
            + 'Find the test that wrote it and give it a temporary root. If something else on this machine made the change during the run '
              '(a package update), run again.\n' + '!' * 100)


def check(before: dict, **kw) -> list[str]:
    return changes(before, snapshot(**kw))


_installed = False


def install() -> None:
    """First statement of every test module, for the ways in that have no runner of their own (unittest discover, one module run alone):
    refuse or drop root (or hold a root run to its one ROOT_TESTS test), and unless run.py or pytest compares the host at the end, compare
    it here, at exit."""
    global _installed
    if _installed:
        return
    _installed = True
    refuse_loudly(guard, only=hold_to)
    if os.environ.get(CHECKED_BY):
        return
    os.environ[CHECKED_BY] = 'atexit'
    before = snapshot()

    def at_exit():
        found = check(before)
        if found:
            sys.stdout.flush()
            print(report(found), file=sys.stderr, flush=True)
            os._exit(1)                       # unittest has already chosen its exit code; this overrides it
    atexit.register(at_exit)
