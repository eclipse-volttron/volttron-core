"""The platform's poetry project, written from the environment in one step (volttron.server.environment).

Before, the first start ran ``poetry add`` for each editable install and then for everything ``pip list`` showed:
resolving the editable checkouts with nothing pinned could upgrade packages (volttron-core among them) in the
running environment, and a conflict left part of the project behind (volttron-core#308, #255).
"""
import json
import sys
from importlib import metadata
from pathlib import Path

import pytest

try:
    import tomllib
except ImportError:    # Python 3.10
    import tomli as tomllib

from volttron.server import environment, run_server
from volttron.server.environment import environment_dependencies, environment_project, names_in
from volttron.server.run_server import parse_server_args, setup_poetry_project
from volttron.server.server_options import ServerOptions


class FakeDistribution(metadata.Distribution):

    def __init__(self, name, version, direct_url=None):
        self._files = {"METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"}
        if direct_url is not None:
            self._files["direct_url.json"] = json.dumps(direct_url)

    def read_text(self, filename):
        return self._files.get(filename)

    def locate_file(self, path):
        return Path("/nowhere") / path


def editable(name, path, version="1.0"):
    return FakeDistribution(name, version, {"url": f"file://{path}", "dir_info": {"editable": True}})


def directory(name, path, version="1.0"):
    return FakeDistribution(name, version, {"url": f"file://{path}", "dir_info": {}})


def git(name, url, commit, version="1.0", **extra):
    return FakeDistribution(name, version, {"url": url, "vcs_info": {"vcs": "git", "commit_id": commit}, **extra})


def dependencies(*dists, exclude=()):
    return tomllib.loads(environment_project(dists, exclude))["tool"]["poetry"]["dependencies"]


def test_plain_install_is_pinned_at_its_version():
    assert dependencies(FakeDistribution("PyYAML", "6.0.2"))["PyYAML"] == "6.0.2"


def test_editable_install_is_a_develop_path_dependency():
    deps = dependencies(editable("volttron-core", "/src/core", "2.0.0rc40"))
    assert deps["volttron-core"] == {"path": "/src/core", "develop": True}


def test_non_editable_directory_install_is_a_path_dependency_without_develop():
    assert dependencies(directory("volttron-lib-zmq", "/build/zmq"))["volttron-lib-zmq"] == {
        "path": "/build/zmq", "develop": False}


def test_path_with_quoted_characters():
    assert dependencies(editable("x", "/src/my%20checkout"))["x"]["path"] == "/src/my checkout"


def test_git_install_is_a_git_dependency_at_its_commit():
    deps = dependencies(git("dnp3py", "https://github.com/example/dnp3py.git", "0123abc"),
                        git("sub", "https://example.com/mono.git", "fedcba9", subdirectory="pkg/sub"))
    assert deps["dnp3py"] == {"git": "https://github.com/example/dnp3py.git", "rev": "0123abc"}
    assert deps["sub"] == {"git": "https://example.com/mono.git", "rev": "fedcba9", "subdirectory": "pkg/sub"}


def test_other_vcs_and_remote_archives_are_pinned_by_version():
    hg = FakeDistribution("hgpkg", "0.3", {"url": "https://example.com/r", "vcs_info": {"vcs": "hg",
                                                                                      "commit_id": "1"}})
    archive = FakeDistribution("wheelpkg", "0.4", {"url": "https://example.com/w.whl", "archive_info": {}})
    assert dependencies(hg, archive) == {"python": dependencies()["python"], "hgpkg": "0.3", "wheelpkg": "0.4"}


@pytest.mark.parametrize("order", [1, -1])
def test_a_duplicate_egg_info_beside_an_editable_install_appears_once_as_the_checkout(order):
    dists = [FakeDistribution("volttron_core", "2.0.0rc40"), editable("volttron-core", "/src/core", "2.0.0rc40")]
    deps = dependencies(*dists[::order])
    assert [name for name in deps if name != "python"] == ["volttron-core"]
    assert deps["volttron-core"] == {"path": "/src/core", "develop": True}


def test_excluded_names_and_the_monolithic_meta_package_are_left_out():
    deps = dependencies(FakeDistribution("volttron", "9.3.0"), FakeDistribution("Some_Package", "1"),
                        FakeDistribution("kept", "2"), exclude=["some.package"])
    assert set(deps) == {"python", "kept"}


def test_dotted_names_are_quoted():
    assert dependencies(FakeDistribution("backports.tarfile", "1.2.0"))["backports.tarfile"] == "1.2.0"


def test_project_keeps_python_and_the_test_pypi_source():
    project = tomllib.loads(environment_project([]))
    v = sys.version_info
    assert project["tool"]["poetry"]["dependencies"]["python"] == f"~{v.major}.{v.minor}.{v.micro}"
    assert project["tool"]["poetry"]["package-mode"] is False
    assert project["tool"]["poetry"]["source"] == [{"name": "test-pypi", "url": "https://test.pypi.org/simple/",
                                                    "priority": "supplemental"}]


def test_default_is_the_running_environment():
    deps = tomllib.loads(environment_project())["tool"]["poetry"]["dependencies"]
    assert any(environment.canonical_name(name) == "volttron-core" for name in deps)


def test_names_in_a_conflict_message():
    deps = environment_dependencies([FakeDistribution("Foo_Bar", "1"), FakeDistribution("baz", "2"),
                                     FakeDistribution("qux", "3")])
    message = "Because foo-bar (1) depends on baz (>=3) and baz is pinned to 2, version solving failed."
    assert names_in(message, deps) == ["baz", "Foo_Bar"]


# ---------------------------------------------------------------------------------------- setup_poetry_project

class Completed:

    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


@pytest.fixture
def fake_environment(monkeypatch):
    dists = [editable("volttron-core", "/src/core", "2.0.0rc40"), FakeDistribution("foo-bar", "1"),
             FakeDistribution("baz", "2"), FakeDistribution("dropped", "1")]
    monkeypatch.setattr(run_server.metadata, "distributions", lambda: dists)
    return dists


def fake_poetry(monkeypatch, result, lock_text=None):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        directory = Path(cmd[cmd.index("--directory") + 1])
        assert (directory / "pyproject.toml").is_file()
        if lock_text is not None:
            (directory / "poetry.lock").write_text(lock_text)
        return result

    monkeypatch.setattr(run_server.subprocess, "run", run)
    return calls


def test_first_start_writes_the_project_and_locks_it_with_this_interpreters_poetry(tmp_path, monkeypatch,
                                                                                   fake_environment):
    calls = fake_poetry(monkeypatch, Completed(0), lock_text="# lock")
    setup_poetry_project(tmp_path, exclude=["dropped"])
    assert calls == [[sys.executable, "-m", "poetry", "lock", "--no-interaction", "--directory", tmp_path.as_posix()]]
    deps = tomllib.loads((tmp_path / "pyproject.toml").read_text())["tool"]["poetry"]["dependencies"]
    assert set(deps) == {"python", "volttron-core", "foo-bar", "baz"}
    assert (tmp_path / "poetry.lock").exists()


def test_a_project_that_will_not_lock_is_removed_with_its_lock_file_and_the_conflict_named(tmp_path, monkeypatch,
                                                                                          fake_environment):
    message = "Because foo-bar (1) depends on baz (>=3) and baz is pinned to 2, version solving failed."
    fake_poetry(monkeypatch, Completed(1, stderr=message), lock_text="partial")
    with pytest.raises(RuntimeError) as error:
        setup_poetry_project(tmp_path)
    assert not (tmp_path / "pyproject.toml").exists() and not (tmp_path / "poetry.lock").exists()
    text = str(error.value)
    assert "Distributions in poetry's message: baz, foo-bar." in text
    assert message in text and "poetry-project-exclude" in text


def test_an_existing_project_is_only_locked(tmp_path, monkeypatch, fake_environment):
    (tmp_path / "pyproject.toml").write_text("[tool.poetry]\n")
    calls = []

    class Popen:

        def __init__(self, cmd, **kwargs):
            calls.append(cmd)
            self.returncode = 0

        def communicate(self):
            return b"", b""

    monkeypatch.setattr(run_server.subprocess, "Popen", Popen)
    setup_poetry_project(tmp_path)
    assert calls == [[sys.executable, "-m", "poetry", "lock", "--directory", tmp_path.as_posix()]]
    assert (tmp_path / "pyproject.toml").read_text() == "[tool.poetry]\n"


# ---------------------------------------------------------------------------------------- poetry-project-exclude

@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "volttron_home"
    home.mkdir()
    monkeypatch.setenv("VOLTTRON_HOME", str(home))
    monkeypatch.delenv("SKIP_VOLTTRON_CONFIG", raising=False)
    return home


def parse(home, args=(), config=None):
    cfg = home / "config"
    if config is not None:
        cfg.write_text(config)
    options = ServerOptions(config_file=cfg) if cfg.exists() else ServerOptions(volttron_home=home)
    return parse_server_args(list(args), options, home)


def test_exclude_is_empty_by_default(home):
    assert parse(home).poetry_project_exclude == []


def test_exclude_from_the_command_line_and_the_config_file(home):
    opts = parse(home, ["--poetry-project-exclude", "b, c", "--poetry-project-exclude=d"],
                 config="[volttron]\npoetry-project-exclude = a b\n")
    assert opts.poetry_project_exclude == ["a", "b", "c", "d"]


def test_exclude_is_stored_and_read_back(home):
    options = ServerOptions(volttron_home=home)
    options.poetry_project_exclude = ["dnp3py", "other"]
    options.store()
    assert "poetry-project-exclude = dnp3py, other" in (home / "config").read_text()
    assert ServerOptions(config_file=home / "config").poetry_project_exclude == ["dnp3py", "other"]
    assert parse(home).poetry_project_exclude == ["dnp3py", "other"]


# ------------------------------------------------------------------- local wheels and drift (volttron-core#404)

def local_wheel(name, version="1.0"):
    return FakeDistribution(name, version, {"url": f"file:///build/{name}-{version}-py3-none-any.whl",
                                            "archive_info": {}})


def test_local_wheel_installs_are_named_but_remote_archives_and_excluded_names_are_not():
    dists = [local_wheel("my-lib"), local_wheel("skipped-lib"), FakeDistribution("plain", "1"),
             FakeDistribution("remote", "1", {"url": "https://example.org/remote-1.tar.gz", "archive_info": {}})]
    assert environment.local_archive_installs(dists, exclude=["skipped_lib"]) == ["my-lib"]
    assert dependencies(local_wheel("my-lib", "1.2.3"))["my-lib"] == "1.2.3"        # still recorded by version


def test_first_start_warns_about_each_local_wheel_install(tmp_path, monkeypatch, fake_environment, caplog):
    fake_environment.append(local_wheel("my-lib"))
    fake_poetry(monkeypatch, Completed(0), lock_text="# lock")
    with caplog.at_level("WARNING", logger=run_server._log.name):
        setup_poetry_project(tmp_path)
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 1 and warnings[0].startswith("my-lib was installed from a local file")
    assert "vctl install-lib" in warnings[0] and "poetry-project-exclude" in warnings[0]


LOCK = '''
[[package]]
name = "six"
version = "1.16.0"

[[package]]
name = "PyYAML"
version = "6.0.2"

[[package]]
name = "gone"
version = "2.0"

[[package]]
name = "volttron-core"
version = "2.0.0rc40"
source = { type = "directory", url = "/src/core" }

[[package]]
name = "windows-only"
version = "1.0"
markers = "sys_platform == 'nonesuch'"
'''


def drift(tmp_path, *dists, lock=LOCK):
    (tmp_path / "poetry.lock").write_text(lock)
    return {d.name: d for d in environment.find_drift(tmp_path, dists)}


BASE = [FakeDistribution("six", "1.16.0"), FakeDistribution("PyYAML", "6.0.2"), FakeDistribution("gone", "2.0"),
        editable("volttron-core", "/src/core", "2.0.0rc40")]


def base_with(*replacements):
    names = {canonical(r.metadata["Name"]) for r in replacements}
    return [d for d in BASE if canonical(d.metadata["Name"]) not in names] + list(replacements)


def canonical(name):
    return environment.canonical_name(name)


def test_no_drift_when_the_environment_matches_the_project(tmp_path):
    assert drift(tmp_path, *BASE, FakeDistribution("extra-pip-install", "9")) == {}


def test_a_newer_version_is_an_upgrade_and_an_older_one_a_downgrade(tmp_path):
    found = drift(tmp_path, *base_with(FakeDistribution("six", "1.17.0"), FakeDistribution("PyYAML", "6.0.1")))
    assert found["six"].kind == "upgrade" and found["six"].add == ("six==1.17.0", )
    assert found["PyYAML"].kind == "downgrade" and found["PyYAML"].describe() == (
        "PyYAML is 6.0.1 in the current Python environment and 6.0.2 for this VOLTTRON instance")


def test_a_version_that_cannot_be_ordered_is_a_change(tmp_path):
    lock = '[[package]]\nname = "odd"\nversion = "not-a-version"\n'
    assert drift(tmp_path, FakeDistribution("odd", "other"), lock=lock)["odd"].kind == "changed"
    assert drift(tmp_path, FakeDistribution("odd", "not-a-version"), lock=lock) == {}


def test_a_locked_package_that_is_not_installed_is_missing(tmp_path):
    found = drift(tmp_path, *[d for d in BASE if d.metadata["Name"] != "gone"])
    assert list(found) == ["gone"] and found["gone"].kind == "missing"
    assert found["gone"].describe() == ("gone 2.0 is recorded for this VOLTTRON instance but not installed in the "
                                        "current Python environment")


def test_a_checkouts_version_and_packages_for_other_platforms_are_not_compared(tmp_path):
    # volttron-core is the locked checkout at another version; windows-only's marker does not apply here.
    assert drift(tmp_path, *base_with(editable("volttron-core", "/src/core", "2.0.0rc41"))) == {}


def test_an_editable_install_the_project_records_from_the_index_is_a_source_change(tmp_path):
    # The project took volttron-core from the index; the environment has a checkout of the same version. The next
    # poetry operation would replace the checkout with the index's copy.
    lock = '[[package]]\nname = "volttron-core"\nversion = "2.0.0rc40"\n'
    found = drift(tmp_path, editable("volttron-core", "/src/core", "2.0.0rc40"), lock=lock)["volttron-core"]
    assert found.kind == "source" and found.editable and found.add == ("/src/core", )
    assert found.describe() == ("volttron-core is installed in the current Python environment from directory "
                                "/src/core, but this VOLTTRON instance records it from the package index")


def test_a_checkout_at_another_path_or_an_index_install_of_a_locked_checkout_is_a_source_change(tmp_path):
    lock = '[[package]]\nname = "volttron-core"\nversion = "2.0.0rc40"\nsource = { type = "directory", url = "/src/core" }\n'
    moved = drift(tmp_path, editable("volttron-core", "/elsewhere/core", "2.0.0rc40"), lock=lock)["volttron-core"]
    assert "environment from directory /elsewhere/core" in moved.describe()
    assert "records it from directory /src/core" in moved.describe()
    from_index = drift(tmp_path, FakeDistribution("volttron-core", "2.0.0rc40"), lock=lock)["volttron-core"]
    assert from_index.kind == "source" and from_index.add == ("volttron-core==2.0.0rc40", )


def test_git_and_wheel_installs_are_added_from_where_they_came(tmp_path):
    lock = '[[package]]\nname = "a"\nversion = "1"\n\n[[package]]\nname = "b"\nversion = "1"\n'
    found = drift(tmp_path, git("a", "https://example.org/a.git", "abc123", subdirectory="pkg"),
                  FakeDistribution("b", "1", {"url": "file:///wheels/b-1-py3-none-any.whl", "archive_info": {}}),
                  lock=lock)
    assert found["a"].add == ("git+https://example.org/a.git@abc123#subdirectory=pkg", )
    assert found["b"].add == ("/wheels/b-1-py3-none-any.whl", ) and not found["b"].editable


def test_a_relative_locked_path_and_a_named_index_are_understood(tmp_path):
    (tmp_path / "src" / "agent").mkdir(parents=True)
    lock = ('[[package]]\nname = "agent"\nversion = "1.0"\nsource = { type = "directory", url = "src/agent" }\n\n'
            '[[package]]\nname = "testpkg"\nversion = "0.1"\n'
            'source = { type = "legacy", url = "https://test.pypi.org/simple", reference = "test-pypi" }\n')
    assert drift(tmp_path, editable("agent", str(tmp_path / "src" / "agent")), FakeDistribution("testpkg", "0.1"),
                 lock=lock) == {}


def test_a_locked_wheel_file_is_compared_by_path_and_version(tmp_path):
    lock = ('[[package]]\nname = "my-lib"\nversion = "1.0"\n'
            'source = { type = "file", url = "/home/wheelhouse/my_lib-1.0-py3-none-any.whl" }\n')
    wheel = FakeDistribution("my-lib", "1.0", {"url": "file:///home/wheelhouse/my_lib-1.0-py3-none-any.whl",
                                                "archive_info": {}})
    assert drift(tmp_path, wheel, lock=lock) == {}
    message = drift(tmp_path, FakeDistribution("my-lib", "1.0"), lock=lock)["my-lib"].describe()
    assert "environment from the package index" in message and "file /home/wheelhouse" in message


GIT_LOCK = ('[[package]]\nname = "dnp3py"\nversion = "0.3.0"\n[package.source]\ntype = "git"\n'
            'url = "https://github.com/example/dnp3py.git"\nreference = "main"\n'
            'resolved_reference = "0123456789abcdef0123456789abcdef01234567"\n')


def test_a_git_package_at_another_commit_of_the_same_repository_is_a_revision_change(tmp_path):
    # The next poetry operation would check out the locked commit again, so this is not left alone.
    moved = git("dnp3py", "https://github.com/example/dnp3py.git", "fedcba9876543210fedcba9876543210fedcba98", "0.3.0")
    found = drift(tmp_path, moved, lock=GIT_LOCK)["dnp3py"]
    assert found.kind == "revision"
    assert found.add == ("git+https://github.com/example/dnp3py.git@fedcba9876543210fedcba9876543210fedcba98", )
    assert found.describe() == ("dnp3py is at commit fedcba987654 in the current Python environment and "
                                "0123456789ab for this VOLTTRON instance (https://github.com/example/dnp3py.git)")
    assert found.installed() == "commit fedcba987654"


def test_a_git_package_at_the_locked_commit_is_not_a_change_even_abbreviated(tmp_path):
    for commit in ("0123456789abcdef0123456789abcdef01234567", "0123456789AB"):
        same = git("dnp3py", "https://github.com/example/dnp3py.git", commit, "0.3.0")
        assert drift(tmp_path, same, lock=GIT_LOCK) == {}


def test_a_git_package_without_a_recorded_commit_is_not_compared(tmp_path):
    lock = GIT_LOCK.replace('resolved_reference = "0123456789abcdef0123456789abcdef01234567"\n', "")
    other = git("dnp3py", "https://github.com/example/dnp3py.git", "fedcba98", "0.3.0")
    assert drift(tmp_path, other, lock=lock) == {}


def test_versions_are_compared_normalized(tmp_path):
    lock = '[[package]]\nname = "thing"\nversion = "2.0.0rc1"\n'
    assert drift(tmp_path, FakeDistribution("thing", "2.0.0-rc.1"), lock=lock) == {}


def test_no_lock_file_means_nothing_to_compare_and_a_bad_one_is_an_error(tmp_path):
    assert environment.find_drift(tmp_path, []) == []
    (tmp_path / "poetry.lock").write_text("this is [not toml")
    with pytest.raises(ValueError):
        environment.find_drift(tmp_path, [])


# ------------------------------------------------------------- what depends on a missing package

DEPENDENT_LOCK = '''
[[package]]
name = "needs-gone"
version = "1"
[package.dependencies]
gone = ">=1"

[[package]]
name = "optional-user"
version = "1"
[package.dependencies]
gone = {version = ">=1", optional = true}

[[package]]
name = "other-platform"
version = "1"
[package.dependencies]
gone = {version = ">=1", markers = "sys_platform == 'nonesuch'"}

[[package]]
name = "not-installed-either"
version = "1"
[package.dependencies]
gone = ">=1"

[[package]]
name = "gone"
version = "2.0"
'''


def test_only_installed_packages_with_a_required_dependency_count_as_dependents(tmp_path):
    (tmp_path / "poetry.lock").write_text(DEPENDENT_LOCK)
    installed = [FakeDistribution(n, "1") for n in ("needs-gone", "optional-user", "other-platform")]
    assert environment.locked_dependents(tmp_path, ["gone", "free"], installed) == {"gone": ["needs-gone"], "free": []}


def test_the_projects_own_dependency_names_are_read_in_both_layouts(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[tool.poetry.dependencies]\npython = "~3.11"\nSix = "1"\n"a.b" = "2"\n'
                                             '[project]\ndependencies = ["Needs_Gone (>=1)", "plain==2"]\n')
    assert environment.project_dependency_names(tmp_path) == {"six", "a-b", "needs-gone", "plain"}


# --------------------------------------------------------------------------- what the server does about it

from volttron.server import environment_changes
from volttron.server.environment_changes import EnvironmentChangesRefused, plan_changes, reconcile_environment


def D(name, kind, **kw):
    return environment.Drift(name, kind, "1.0", "2.0" if kind != "missing" else None,
                             add=(f"{name}==2.0", ), **kw)


def test_the_tiers():
    drifts = [D("up", "upgrade"), D("down", "downgrade"), D("src", "source", installed_source=("directory", "/s")),
              D("odd", "changed"), D("rev", "revision", installed_revision="abcdef0123456789"),
              D("free", "missing"), D("needed", "missing")]
    plan = plan_changes(drifts, {"needed": ["boss"]})
    assert [d.name for d in plan.adopt] == ["up"] and [d.name for d in plan.drop] == ["free"] and not plan.repair
    assert [(d.name, why) for d, why in plan.blocked] == [
        ("down", "--accept-env-changes keeps 2.0 and records it"),
        ("src", "--accept-env-changes keeps the install from directory /s and records it"),
        ("odd", "--accept-env-changes keeps 2.0 and records it"),
        ("rev", "--accept-env-changes keeps commit abcdef012345 and records it"),
        ("needed", "required by boss; --repair-missing installs 1.0 again")]


def test_accepting_changes_does_not_install_anything_and_repairing_does_not_accept_anything():
    drifts = [D("down", "downgrade"), D("needed", "missing"), D("free", "missing")]
    accepted = plan_changes(drifts, {"needed": ["boss"]}, accept=True)
    assert [d.name for d in accepted.adopt] == ["down"] and [d.name for d, _ in accepted.blocked] == ["needed"]
    assert not accepted.repair
    repaired = plan_changes(drifts, {"needed": ["boss"]}, repair=True)
    assert [d.name for d in repaired.repair] == ["needed", "free"] and not repaired.drop       # restored, not dropped
    assert [d.name for d, _ in repaired.blocked] == ["down"] and not repaired.adopt


class Result:

    def __init__(self, returncode=0, stderr="", stdout=""):
        self.returncode, self.stderr, self.stdout = returncode, stderr, stdout


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A platform project whose poetry is faked: every command is recorded and ``results`` says how each ends."""
    (tmp_path / "pyproject.toml").write_text('[tool.poetry.dependencies]\npython = "~3.11"\nsix = "1.16.0"\n'
                                             'PyYAML = "6.0.2"\ngone = "2.0"\n')
    (tmp_path / "poetry.lock").write_text(LOCK)
    state = type("State", (), {"calls": [], "results": [], "edit": None})()

    def run(cmd, **kwargs):
        state.calls.append(cmd[cmd.index("--directory") + 2:])
        if state.edit:
            (tmp_path / "pyproject.toml").write_text(state.edit)
            (tmp_path / "poetry.lock").write_text("# edited")
        return state.results.pop(0) if state.results else Result()

    monkeypatch.setattr(environment_changes.subprocess, "run", run)
    state.path = tmp_path
    return state


def test_nothing_to_do_when_the_environment_matches(project):
    assert not reconcile_environment(project.path, distributions=BASE) and project.calls == []


def test_an_upgrade_is_recorded_with_one_poetry_add_and_the_old_files_are_kept(project, caplog):
    project.edit = "[tool.poetry.dependencies]\n"
    with caplog.at_level("WARNING", logger=environment_changes._log.name):
        plan = reconcile_environment(project.path, distributions=base_with(FakeDistribution("six", "1.17.0")))
    assert [d.name for d in plan.adopt] == ["six"]
    assert project.calls == [["add", "--lock", "six==1.17.0", "--no-interaction"]]
    assert (project.path / "poetry.lock.bak").read_text() == LOCK and "six = " in (project.path / "pyproject.toml.bak").read_text()
    assert [r.getMessage() for r in caplog.records] == [
        "Recording a change to the environment for this VOLTTRON instance: six is 1.17.0 in the current Python "
        "environment and 1.16.0 for this VOLTTRON instance"]


def test_a_downgrade_is_refused_with_the_changes_and_how_to_go_on(project):
    with pytest.raises(EnvironmentChangesRefused) as refused:
        reconcile_environment(project.path, distributions=base_with(FakeDistribution("six", "1.15.0")))
    text = str(refused.value)
    assert ("downgrade six is 1.15.0 in the current Python environment and 1.16.0 for this VOLTTRON instance "
            "(--accept-env-changes keeps 1.15.0 and records it)") in text
    assert "start with --accept-env-changes" in text and "--repair-missing" not in text and "vctl install-lib" in text
    assert "platform's project" not in text and "Also done" not in text
    assert project.calls == [] and not (project.path / "poetry.lock.bak").exists()      # nothing touched


def test_a_refusal_also_lists_what_would_be_recorded_or_dropped_anyway(project):
    (project.path / "poetry.lock").write_text(LOCK + '\n[[package]]\nname = "free"\nversion = "3"\n')
    (project.path / "pyproject.toml").write_text((project.path / "pyproject.toml").read_text() + 'free = "3"\n')
    with pytest.raises(EnvironmentChangesRefused) as refused:
        reconcile_environment(project.path, distributions=base_with(FakeDistribution("six", "1.17.0"),
                                                                    FakeDistribution("PyYAML", "6.0.1")))
    needs, anyway = str(refused.value).split("Needs a decision:")[1].split("Also done when the server starts")
    assert "PyYAML" in needs and "six" not in needs
    assert "upgrade   six is 1.17.0 in the current Python environment and 1.16.0 for this VOLTTRON instance " \
           "(recorded)" in anyway
    assert "missing   free 3 is recorded" in anyway and "(dropped from the record; nothing requires it)" in anyway
    assert project.calls == []


def test_a_refusal_needing_both_flags_says_they_go_in_opposite_directions_and_combine(project):
    (project.path / "poetry.lock").write_text(LOCK + '\n[[package]]\nname = "boss"\nversion = "1"\n'
                                              '[package.dependencies]\ngone = ">=2"\n')
    present = [d for d in base_with(FakeDistribution("six", "1.15.0")) if d.metadata["Name"] != "gone"]
    with pytest.raises(EnvironmentChangesRefused) as refused:
        reconcile_environment(project.path, distributions=present + [FakeDistribution("boss", "1")])
    text = str(refused.value)
    assert "start with --accept-env-changes." in text and "start with --repair-missing." in text
    assert "opposite directions" in text and "start with --accept-env-changes --repair-missing" in text


def test_a_refusal_needing_one_flag_does_not_explain_combining_them(project):
    with pytest.raises(EnvironmentChangesRefused) as refused:
        reconcile_environment(project.path, distributions=base_with(FakeDistribution("six", "1.15.0")))
    assert "opposite directions" not in str(refused.value)


def test_a_downgrade_with_the_flag_is_recorded_and_editable_installs_get_their_own_command(project):
    environment_ = base_with(FakeDistribution("six", "1.15.0"), editable("PyYAML", "/src/yaml", "6.0.2"))
    plan = reconcile_environment(project.path, accept=True, distributions=environment_)
    assert {d.name for d in plan.adopt} == {"six", "PyYAML"}
    assert project.calls == [["add", "--lock", "six==1.15.0", "--no-interaction"],
                             ["add", "--lock", "--editable", "/src/yaml", "--no-interaction"]]


def test_a_missing_package_nothing_needs_is_dropped_without_a_flag(project):
    project.edit = "[tool.poetry.dependencies]\n"
    plan = reconcile_environment(project.path, distributions=[d for d in BASE if d.metadata["Name"] != "gone"])
    assert [d.name for d in plan.drop] == ["gone"]
    assert project.calls == [["remove", "--lock", "gone", "--no-interaction"]]


def test_a_missing_package_only_the_lock_knows_is_not_removed_with_poetry(project):
    # "gone" is not one of the project's own dependencies (it is only another package's), so there is nothing to remove.
    (project.path / "pyproject.toml").write_text('[tool.poetry.dependencies]\npython = "~3.11"\nsix = "1.16.0"\n')
    reconcile_environment(project.path, distributions=[d for d in BASE if d.metadata["Name"] != "gone"])
    assert project.calls == []


def test_a_missing_package_something_needs_is_refused_and_the_accept_flag_does_not_help(project):
    (project.path / "poetry.lock").write_text(LOCK + '\n[[package]]\nname = "boss"\nversion = "1"\n'
                                              '[package.dependencies]\ngone = ">=2"\n')
    present = [d for d in BASE if d.metadata["Name"] != "gone"] + [FakeDistribution("boss", "1")]
    for accept in (False, True):
        with pytest.raises(EnvironmentChangesRefused) as refused:
            reconcile_environment(project.path, accept=accept, distributions=present)
        assert "required by boss; --repair-missing installs 2.0 again" in str(refused.value)
        assert "start with --accept-env-changes" not in str(refused.value)
    assert project.calls == []


def test_repairing_installs_the_missing_package_after_recording_the_rest(project):
    (project.path / "poetry.lock").write_text(LOCK + '\n[[package]]\nname = "boss"\nversion = "1"\n'
                                              '[package.dependencies]\ngone = ">=2"\n')
    present = [d for d in base_with(FakeDistribution("six", "1.17.0")) if d.metadata["Name"] != "gone"]
    reconcile_environment(project.path, repair=True, distributions=present + [FakeDistribution("boss", "1")])
    assert project.calls == [["add", "--lock", "six==1.17.0", "--no-interaction"],
                             ["install", "--no-root", "--no-interaction"]]


def test_poetry_failing_to_record_restores_the_project_and_says_why(project):
    project.edit = "half written"
    project.results = [Result(1, stderr="Because six (1.17.0) conflicts with foo, version solving failed.")]
    with pytest.raises(EnvironmentChangesRefused) as refused:
        reconcile_environment(project.path, distributions=base_with(FakeDistribution("six", "1.17.0")))
    assert (project.path / "poetry.lock").read_text() == LOCK
    assert 'six = "1.16.0"' in (project.path / "pyproject.toml").read_text()
    assert "left as they were" in str(refused.value) and "version solving failed" in str(refused.value)
    assert "cannot reach a package index" in str(refused.value)


def test_a_failed_repair_says_it_needs_an_index_or_cache(project):
    project.results = [Result(1, stderr="All attempts to connect to pypi.org failed.")]
    with pytest.raises(EnvironmentChangesRefused) as refused:
        reconcile_environment(project.path, repair=True, distributions=[d for d in BASE if d.metadata["Name"] != "gone"])
    assert "could not be installed" in str(refused.value) and "All attempts to connect" in str(refused.value)


def test_an_unreadable_lock_is_a_warning_not_a_refusal(project, caplog):
    (project.path / "poetry.lock").write_text("this is [not toml")
    with caplog.at_level("WARNING", logger=environment_changes._log.name):
        assert not reconcile_environment(project.path, distributions=BASE)
    assert "cannot compare the current Python environment with the packages recorded" in caplog.records[0].getMessage()


def test_the_flags_are_command_line_options_that_are_never_stored(tmp_path):
    options = ServerOptions()
    opts = parse_server_args(["--accept-env-changes", "--repair-missing"], options, tmp_path)
    assert opts.accept_env_changes and opts.repair_missing
    opts = parse_server_args([], options, tmp_path)
    assert not opts.accept_env_changes and not opts.repair_missing
    assert "accept_env_changes" not in {f.name for f in __import__("dataclasses").fields(ServerOptions)}
