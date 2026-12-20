"""pytest's way in (`python -m pytest tests`): never as root, and the host as the run found it at the end. tests/rootguard.py says why (#32).

Done when pytest imports this file, before any test module, so the drop from root (with SF_TESTS_ALLOW_ROOT=1) comes before a test can run."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rootguard  # noqa: E402

rootguard.refuse_loudly(rootguard.guard)
_ours = not os.environ.get(rootguard.CHECKED_BY)
if _ours:
    os.environ[rootguard.CHECKED_BY] = 'pytest'
    _before = rootguard.snapshot()


def pytest_sessionfinish(session, exitstatus):
    if not _ours:
        return
    changed = rootguard.check(_before)
    if changed:
        tr = session.config.pluginmanager.get_plugin('terminalreporter')
        (tr.write_line if tr else print)(rootguard.report(changed))
        session.exitstatus = 1
