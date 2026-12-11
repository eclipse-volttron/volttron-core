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
    return environment.environment_drift(tmp_path, dists)


def test_no_drift_when_the_environment_matches_the_project(tmp_path):
    assert drift(tmp_path, FakeDistribution("six", "1.16.0"), FakeDistribution("pyyaml", "6.0.2"),
                 FakeDistribution("gone", "2.0"), editable("volttron-core", "/src/core", "2.0.0rc40"), FakeDistribution("extra-pip-install", "9")) == []


def test_a_package_changed_with_pip_is_reported(tmp_path):
    messages = drift(tmp_path, FakeDistribution("six", "1.17.0"), FakeDistribution("PyYAML", "6.0.2"),
                     FakeDistribution("gone", "2.0"), editable("volttron-core", "/src/core", "2.0.0rc40"))
    assert messages == ["six is 1.17.0 in the environment but 1.16.0 in the platform's project; the next vctl "
                        "install, install-lib or remove changes it back. Change platform packages with vctl "
                        "install-lib."]


def test_a_locked_package_that_is_not_installed_is_reported(tmp_path):
    messages = drift(tmp_path, FakeDistribution("six", "1.16.0"), FakeDistribution("PyYAML", "6.0.2"), editable("volttron-core", "/src/core", "2.0.0rc40"))
    assert messages == ["gone 2.0 is in the platform's project but not installed; the next vctl install, "
                        "install-lib or remove installs it"]


def test_a_checkouts_version_and_packages_for_other_platforms_are_not_compared(tmp_path):
    # volttron-core is the locked checkout at another version; windows-only's marker does not apply here.
    messages = drift(tmp_path, FakeDistribution("six", "1.16.0"), FakeDistribution("PyYAML", "6.0.2"),
                     FakeDistribution("gone", "2.0"), editable("volttron-core", "/src/core", "2.0.0rc41"))
    assert messages == []


def test_an_editable_install_the_project_records_from_the_index_is_reported(tmp_path):
    # The project took volttron-core from the index; the environment has a checkout of the same version. The next
    # poetry operation would replace the checkout with the index's copy.
    lock = '[[package]]\nname = "volttron-core"\nversion = "2.0.0rc40"\n'
    [message] = drift(tmp_path, editable("volttron-core", "/src/core", "2.0.0rc40"), lock=lock)
    assert message.startswith("volttron-core is installed from directory /src/core but the platform's project "
                              "records it from the package index; the next vctl install, install-lib or remove "
                              "replaces it")


def test_a_checkout_at_another_path_or_an_index_install_of_a_locked_checkout_is_reported(tmp_path):
    lock = '[[package]]\nname = "volttron-core"\nversion = "2.0.0rc40"\nsource = { type = "directory", url = "/src/core" }\n'
    [moved] = drift(tmp_path, editable("volttron-core", "/elsewhere/core", "2.0.0rc40"), lock=lock)
    assert "installed from directory /elsewhere/core" in moved and "records it from directory /src/core" in moved
    [from_index] = drift(tmp_path, FakeDistribution("volttron-core", "2.0.0rc40"), lock=lock)
    assert from_index.startswith("volttron-core is installed from the package index but the platform's project "
                                 "records it from directory /src/core")


def test_a_relative_locked_path_and_a_named_index_are_understood(tmp_path):
    (tmp_path / "src" / "agent").mkdir(parents=True)
    lock = ('[[package]]\nname = "agent"\nversion = "1.0"\nsource = { type = "directory", url = "src/agent" }\n\n'
            '[[package]]\nname = "testpkg"\nversion = "0.1"\n'
            'source = { type = "legacy", url = "https://test.pypi.org/simple", reference = "test-pypi" }\n')
    assert drift(tmp_path, editable("agent", str(tmp_path / "src" / "agent")), FakeDistribution("testpkg", "0.1"),
                 lock=lock) == []


def test_a_locked_wheel_file_is_compared_by_path_and_version(tmp_path):
    lock = ('[[package]]\nname = "my-lib"\nversion = "1.0"\n'
            'source = { type = "file", url = "/home/wheelhouse/my_lib-1.0-py3-none-any.whl" }\n')
    wheel = FakeDistribution("my-lib", "1.0", {"url": "file:///home/wheelhouse/my_lib-1.0-py3-none-any.whl",
                                                "archive_info": {}})
    assert drift(tmp_path, wheel, lock=lock) == []
    [message] = drift(tmp_path, FakeDistribution("my-lib", "1.0"), lock=lock)
    assert "installed from the package index" in message and "file /home/wheelhouse" in message


def test_versions_are_compared_normalized(tmp_path):
    lock = '[[package]]\nname = "thing"\nversion = "2.0.0rc1"\n'
    assert drift(tmp_path, FakeDistribution("thing", "2.0.0-rc.1"), lock=lock) == []


def test_no_lock_file_means_nothing_to_compare_and_a_bad_one_is_reported(tmp_path):
    assert environment.environment_drift(tmp_path, []) == []
    (tmp_path / "poetry.lock").write_text("this is [not toml")
    [message] = environment.environment_drift(tmp_path, [])
    assert message.startswith("cannot compare the environment with the platform's project")


def test_the_start_up_report_is_capped(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(run_server, "environment_drift", lambda path: [f"m{i}" for i in range(25)])
    with caplog.at_level("WARNING", logger=run_server._log.name):
        run_server.report_environment_drift(tmp_path, limit=20)
    messages = [r.getMessage() for r in caplog.records]
    assert messages[:20] == [f"m{i}" for i in range(20)] and messages[20] == "... and 5 more packages differ from " \
                                                                             "the platform's project"
