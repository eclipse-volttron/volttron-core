"""Poetry and installed agents bound to the server's own environment (volttron-core#403).

vctl install, install-lib and remove ran ``poetry`` and ``pip`` from PATH, so an agent could be installed into
another environment (a virtualenv poetry created in VOLTTRON_HOME) and the install then failed or half-succeeded.
"""
import os
import sys
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace

import pytest

from volttron.server import aip, environment
from volttron.server.environment import installed_distribution, poetry_command, poetry_environment


def test_poetry_runs_on_the_servers_interpreter():
    assert poetry_command("add", "x") == [sys.executable, "-m", "poetry", "add", "x"]


def test_in_a_virtualenv_poetry_is_pointed_at_it(monkeypatch):
    monkeypatch.setattr(sys, "prefix", "/srv/venv")
    monkeypatch.setattr(sys, "base_prefix", "/usr")
    env = poetry_environment({"PATH": "/usr/bin", "VIRTUAL_ENV": "/some/other/venv"})
    assert env["VIRTUAL_ENV"] == "/srv/venv"
    assert env["POETRY_VIRTUALENVS_CREATE"] == "false" and env["POETRY_KEYRING_ENABLED"] == "false"
    assert env["PATH"] == "/usr/bin"


def test_outside_a_virtualenv_another_virtualenv_is_not_used(monkeypatch):
    monkeypatch.setattr(sys, "prefix", "/usr")
    monkeypatch.setattr(sys, "base_prefix", "/usr")
    env = poetry_environment({"VIRTUAL_ENV": "/some/other/venv"})
    assert "VIRTUAL_ENV" not in env and env["POETRY_VIRTUALENVS_CREATE"] == "false"


def test_a_distribution_installed_after_start_up_is_found(tmp_path, monkeypatch):
    site = tmp_path / "site-packages"
    site.mkdir()
    monkeypatch.syspath_prepend(str(site))
    with pytest.raises(metadata.PackageNotFoundError):
        installed_distribution("volttron-late-agent")
    info = site / "volttron_late_agent-1.2.3.dist-info"          # what an install writes while the server runs
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: volttron-late-agent\nVersion: 1.2.3\n")
    # importlib.metadata keeps a directory's listing until its modification time changes, and the kernel's timestamps
    # are coarse: written within the same tick as the first lookup, the new directory would not be seen (flaky on
    # Python 3.10). A real install happens long after the server's first lookup, so only the test needs the bump.
    stat = site.stat()
    os.utime(site, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))
    assert installed_distribution("volttron_late_agent") == ("1.2.3", str(site))


# ------------------------------------------------------------------------- the install path in aip
@pytest.fixture
def platform(tmp_path, monkeypatch):
    """An AIPplatform with only what install_agent_or_lib_source uses, and poetry recorded instead of run."""
    calls = []
    monkeypatch.setattr(aip, "execute_command", lambda cmd, env=None, cwd=None, **kw: calls.append((cmd, env)) or "")
    plat = aip.AIPplatform.__new__(aip.AIPplatform)
    plat._server_opts = SimpleNamespace(poetry_project_path=tmp_path / "volttron_home")
    plat.calls = calls
    return plat


def _assert_pinned(calls):
    assert calls
    for cmd, env in calls:
        assert cmd[:3] == [sys.executable, "-m", "poetry"]
        assert env["POETRY_VIRTUALENVS_CREATE"] == "false"


def test_install_runs_poetry_pinned_and_reads_the_result_from_the_servers_environment(platform, monkeypatch):
    monkeypatch.setattr(aip, "installed_distribution", lambda name: ("2.0.0", "/srv/venv/site-packages"))
    assert platform.install_agent_or_lib_source("volttron-listener") == (
        "volttron-listener", "volttron-listener-2.0.0", "/srv/venv/site-packages")
    _assert_pinned(platform.calls)
    assert platform.calls[-1][0][-2:] == ["add", "volttron-listener"]


def test_an_install_that_landed_elsewhere_is_reported(platform, monkeypatch):
    def missing(name):
        raise metadata.PackageNotFoundError(name)
    monkeypatch.setattr(aip, "installed_distribution", missing)
    with pytest.raises(RuntimeError, match=r"not in the server's environment"):
        platform.install_agent_or_lib_source("volttron-listener")


def test_force_reads_the_current_version_from_the_servers_environment(platform, monkeypatch):
    monkeypatch.setattr(aip, "installed_distribution", lambda name: ("1.0.0", "/srv/venv/site-packages"))
    platform.install_agent_or_lib_source("volttron-listener", force=True)
    _assert_pinned(platform.calls)
    commands = [cmd[3:] for cmd, _ in platform.calls]
    assert any(c[-3:] == ["remove", "volttron-listener", "--dry-run"] for c in commands)
    assert any(c[-2:] == ["volttron-listener==1.0.0", "--dry-run"] for c in commands)


def test_remove_library_runs_poetry_pinned(platform):
    platform.remove_library("volttron-listener")
    _assert_pinned(platform.calls)
    assert platform.calls[0][0][-2:] == ["remove", "volttron-listener"]


def test_core_no_longer_runs_pip():
    for module in (aip, environment):
        assert '"pip"' not in Path(module.__file__).read_text()
