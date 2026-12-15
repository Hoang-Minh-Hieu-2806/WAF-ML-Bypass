"""Windows-safe pytest temp dir for the demo console (F-01).

pytest's shared %TEMP%/pytest-of-<user>/pytest-current can be a stale symlink that
raises WinError 5 while pytest cleans up at session end. A per-run basetemp leaves
the shared root alone. Explicit --basetemp always wins.
"""
import shutil
import tempfile


def pytest_configure(config):
    if not config.option.basetemp:
        base = tempfile.mkdtemp(prefix="pytest-demo-")
        config.option.basetemp = base
        config.add_cleanup(lambda: shutil.rmtree(base, ignore_errors=True))
