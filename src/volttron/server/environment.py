# -*- coding: utf-8 -*- {{{
# ===----------------------------------------------------------------------===
#
#                 Installable Component of Eclipse VOLTTRON
#
# ===----------------------------------------------------------------------===
#
# Copyright 2026 Battelle Memorial Institute
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not
# use this file except in compliance with the License. You may obtain a copy
# of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.
#
# ===----------------------------------------------------------------------===
# }}}
"""The platform's poetry project, written from the running interpreter's environment.

On its first start the server records the environment it runs in as ``$VOLTTRON_HOME/pyproject.toml``, the poetry
project it later adds agents to. Every distribution is recorded as it is installed, so ``poetry lock`` resolves to
the environment and changes nothing in it.
"""
from __future__ import annotations

import importlib
import json
import os
import re
import sys
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import Iterable, Mapping
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

# The Monolithic VOLTTRON meta-package: never a dependency of the instance's poetry project.
ALWAYS_EXCLUDED = ("volttron", )


def canonical_name(name: str) -> str:
    """The PEP 503 normalized form of a distribution name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _toml_string(value: str) -> str:
    # A JSON string without ASCII escaping is a valid TOML basic string.
    return json.dumps(value, ensure_ascii=False)


def _path_from_url(url: str) -> str:
    return url2pathname(unquote(urlparse(url).path))


def dependency_spec(dist: metadata.Distribution) -> tuple[bool, str]:
    """How ``dist`` is recorded: ``(from_source, spec)``, ``from_source`` being true for a directory or git install.

    An editable install is a ``develop = true`` path dependency and a non-editable directory install a ``develop =
    false`` one, so poetry never replaces a checkout or a local build with the index's copy. A git install is a git
    dependency at its exact commit. Anything else is its installed version.
    """
    text = dist.read_text("direct_url.json")
    info = json.loads(text) if text else {}
    url = info.get("url", "")
    if "dir_info" in info and url.startswith("file:"):
        develop = "true" if info["dir_info"].get("editable") else "false"
        return True, f"{{ path = {_toml_string(_path_from_url(url))}, develop = {develop} }}"
    vcs = info.get("vcs_info", {})
    if vcs.get("vcs") == "git" and vcs.get("commit_id"):
        spec = f"git = {_toml_string(url)}, rev = {_toml_string(vcs['commit_id'])}"
        if info.get("subdirectory"):
            spec += f", subdirectory = {_toml_string(info['subdirectory'])}"
        return True, f"{{ {spec} }}"
    return False, _toml_string(dist.version)


def environment_dependencies(distributions: Iterable[metadata.Distribution],
                             exclude: Iterable[str] = ()) -> dict[str, str]:
    """The project's dependencies, name to TOML value, one per distribution, sorted by canonical name.

    A distribution installed twice (a checkout's ``src/*.egg-info`` beside its editable install) appears once, the
    directory or git install winning. The names in ``exclude`` and the Monolithic ``volttron`` meta-package are left
    out.
    """
    excluded = {canonical_name(name) for name in (*ALWAYS_EXCLUDED, *exclude)}
    entries: dict[str, tuple[str, bool, str]] = {}
    for dist in distributions:
        name = dist.metadata["Name"]
        if not name or canonical_name(name) in excluded:
            continue
        from_source, spec = dependency_spec(dist)
        key = canonical_name(name)
        if key not in entries or (from_source and not entries[key][1]):
            entries[key] = (name, from_source, spec)
    return {name: spec for _, (name, _, spec) in sorted(entries.items())}


def environment_project(distributions: Iterable[metadata.Distribution] | None = None,
                        exclude: Iterable[str] = ()) -> str:
    """The text of the platform's ``pyproject.toml``: every distribution in ``distributions`` (by default the
    running interpreter's environment) as installed, Python pinned to the running version, and the test-pypi index
    as a supplemental source."""
    if distributions is None:
        distributions = metadata.distributions()
    v = sys.version_info
    lines = [
        "[tool.poetry]",
        'name = "volttron"',
        'version = "0.1.0"',
        'description = ""',
        'authors = ["volttron <volttron@pnnl.gov>"]',
        "package-mode = false",
        "",
        "[tool.poetry.dependencies]",
        f'python = "~{v.major}.{v.minor}.{v.micro}"',
    ]
    # Names are quoted: they may contain dots (backports.tarfile).
    lines += [f"{_toml_string(name)} = {spec}" for name, spec in environment_dependencies(distributions, exclude).items()]
    lines += [
        "",
        "[[tool.poetry.source]]",
        'name = "test-pypi"',
        'url = "https://test.pypi.org/simple/"',
        'priority = "supplemental"',
        "",
        "[build-system]",
        'requires = ["poetry-core>=2.0.0,<3.0.0"]',
        'build-backend = "poetry.core.masonry.api"',
        "",
    ]
    return "\n".join(lines)


def names_in(text: str, names: Iterable[str]) -> list[str]:
    """The ``names`` that occur in ``text`` (poetry's message about a conflict), compared in canonical form."""
    words = {canonical_name(word) for word in re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]|[A-Za-z0-9]", text)}
    return [name for name in names if canonical_name(name) in words]


def poetry_command(*args: str) -> list[str]:
    """A poetry command run by the server's own interpreter (poetry is a dependency of volttron-core), not the first
    ``poetry`` on PATH, which need not belong to the server's environment. Run it with :func:`poetry_environment`."""
    return [sys.executable, "-m", "poetry", *args]


def poetry_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """The process environment for a poetry command that acts on the server's own Python environment.

    Poetry chooses the environment to install into by itself: ``VIRTUAL_ENV`` if set, else its own interpreter when
    ``virtualenvs.create`` is off, else a project virtualenv it creates (in ``$VOLTTRON_HOME`` or its cache). This
    pins the choice to the server's environment, however the server was started: ``VIRTUAL_ENV`` is the server's
    virtualenv (unset when the server does not run in one), poetry never creates a virtualenv, and the keyring is
    off, so a headless server never waits on one.
    """
    env = dict(os.environ if base is None else base)
    if sys.prefix != sys.base_prefix:
        env["VIRTUAL_ENV"] = sys.prefix
    else:
        env.pop("VIRTUAL_ENV", None)
    env["POETRY_VIRTUALENVS_CREATE"] = "false"
    env["POETRY_KEYRING_ENABLED"] = "false"
    return env


def installed_distribution(name: str) -> tuple[str, str]:
    """The version and install location (its site-packages directory) of the distribution ``name``, as the server's
    interpreter sees it: the one that runs the agents. The import caches are invalidated first, so a distribution
    installed while the server runs is found. Raises ``importlib.metadata.PackageNotFoundError``."""
    importlib.invalidate_caches()
    dist = metadata.distribution(name)
    return dist.version, str(dist.locate_file(""))


def local_archive_installs(distributions: Iterable[metadata.Distribution], exclude: Iterable[str] = ()) -> list[str]:
    """The distributions installed from a local file (``pip install ./x.whl``), which the project records by version
    because the file cannot be relied on to still exist. Excluded names are left out."""
    excluded = {canonical_name(name) for name in (*ALWAYS_EXCLUDED, *exclude)}
    names = {}
    for dist in distributions:
        name = dist.metadata["Name"]
        if not name or canonical_name(name) in excluded:
            continue
        text = dist.read_text("direct_url.json")
        info = json.loads(text) if text else {}
        if "archive_info" in info and info.get("url", "").startswith("file:"):
            names.setdefault(canonical_name(name), name)
    return [names[key] for key in sorted(names)]


@dataclass(frozen=True)
class Drift:
    """One package whose installation differs from what this VOLTTRON instance records (its ``poetry.lock``).

    ``kind`` is ``upgrade`` or ``downgrade`` (the installed version is newer or older, from the same source),
    ``changed`` (a version that cannot be ordered), ``source`` (installed from somewhere other than the record says),
    ``revision`` (a git package at another commit of the same repository) or ``missing`` (recorded, not installed).
    ``add`` is what ``poetry add`` takes to record the installed package: a requirement, or a path, git or file
    location, with ``editable`` for a develop install.
    """
    name: str
    kind: str
    locked_version: str
    installed_version: str | None = None
    locked_source: tuple[str, str | None] = ("index", None)
    installed_source: tuple[str, str | None] | None = None
    add: tuple[str, ...] = ()
    editable: bool = False
    locked_revision: str | None = None
    installed_revision: str | None = None

    def describe(self) -> str:
        if self.kind == "missing":
            return (f"{self.name} {self.locked_version} is recorded for this VOLTTRON instance but not installed in "
                    f"the current Python environment")
        if self.kind == "source":
            return (f"{self.name} is installed in the current Python environment from "
                    f"{describe_source(self.installed_source)}, but this VOLTTRON instance records it from "
                    f"{describe_source(self.locked_source)}")
        if self.kind == "revision":
            return (f"{self.name} is at commit {short_commit(self.installed_revision)} in the current Python "
                    f"environment and {short_commit(self.locked_revision)} for this VOLTTRON instance "
                    f"({self.locked_source[1]})")
        return (f"{self.name} is {self.installed_version} in the current Python environment and "
                f"{self.locked_version} for this VOLTTRON instance")

    def installed(self) -> str:
        """The installed side of the difference, in words: what ``--accept-env-changes`` would keep."""
        if self.kind == "source":
            return f"the install from {describe_source(self.installed_source)}"
        if self.kind == "revision":
            return f"commit {short_commit(self.installed_revision)}"
        return str(self.installed_version)


def read_lock(project_dir: str | Path) -> list[dict]:
    """The packages of the project's ``poetry.lock`` (none if there is no lock file). Raises ``OSError`` or
    ``ValueError`` for an unreadable one."""
    try:
        import tomllib
    except ImportError:    # Python 3.10
        import tomli as tomllib
    lock = Path(project_dir) / "poetry.lock"
    if not lock.is_file():
        return []
    return tomllib.loads(lock.read_text()).get("package", [])


def _applies(markers) -> bool:
    """Whether a dependency or package marker holds for this interpreter; an unreadable marker counts as holding."""
    from packaging.markers import InvalidMarker, Marker
    if isinstance(markers, str) and markers:
        try:
            return Marker(markers).evaluate()
        except InvalidMarker:
            return True
    return True


def find_drift(project_dir: str | Path, distributions: Iterable[metadata.Distribution] | None = None) -> list[Drift]:
    """Where the environment differs from what this VOLTTRON instance records (``poetry.lock``), one entry per package.

    Three kinds of difference count: where a package comes from (the index, a directory, a file, a git repository),
    compared with where it was installed from; for packages from an index or a file, the version; and for git
    packages, the commit. A directory or git package's version follows its checkout and is not compared. Packages
    whose markers do not apply here are skipped, and packages installed but not in the project are left alone, as
    poetry leaves them. Raises ``OSError`` or ``ValueError`` if the lock file cannot be read.
    """
    from packaging.version import InvalidVersion, Version

    packages = read_lock(project_dir)
    installed: dict[str, metadata.Distribution] = {}
    for dist in (metadata.distributions() if distributions is None else distributions):
        name = dist.metadata["Name"]
        if name:
            installed.setdefault(canonical_name(name), dist)

    drifts = []
    for package in packages:
        if not _applies(package.get("markers")):
            continue
        name, locked = package.get("name"), package.get("version")
        if not name or not locked:
            continue
        there = _locked_source(package, Path(project_dir))
        dist = installed.get(canonical_name(name))
        if dist is None:
            drifts.append(Drift(name, "missing", locked, locked_source=there))
            continue
        here = _installed_source(dist)
        common = dict(name=name, locked_version=locked, installed_version=dist.version, locked_source=there,
                      installed_source=here)
        if here != there:
            add, editable = _add_arguments(dist, name, here)
            drifts.append(Drift(kind="source", add=add, editable=editable, **common))
        elif there[0] == "git":
            # Same repository; the next poetry operation would check out the locked commit again.
            locked_commit = (package.get("source") or {}).get("resolved_reference")
            installed_commit = _installed_commit(dist)
            if locked_commit and installed_commit and not _same_commit(locked_commit, installed_commit):
                add, editable = _add_arguments(dist, name, here)
                drifts.append(Drift(kind="revision", add=add, editable=editable, locked_revision=locked_commit,
                                    installed_revision=installed_commit, **common))
        elif there[0] in ("index", "file", "url"):
            try:
                a, b = Version(dist.version), Version(locked)
            except InvalidVersion:
                a = b = None
                kind = "changed" if dist.version != locked else None
            else:
                kind = None if a == b else "upgrade" if a > b else "downgrade"
            if kind:
                add, editable = _add_arguments(dist, name, here)
                drifts.append(Drift(kind=kind, add=add, editable=editable, **common))
    return drifts


def locked_dependents(project_dir: str | Path, names: Iterable[str],
                      distributions: Iterable[metadata.Distribution] | None = None) -> dict[str, list[str]]:
    """The installed packages that the project records as requiring each of ``names`` (on this interpreter): the
    ones a package's removal would break. Optional dependencies do not count."""
    targets = {canonical_name(name) for name in names}
    present = {canonical_name(d.metadata["Name"]) for d in (metadata.distributions() if distributions is None
                                                            else distributions) if d.metadata["Name"]}
    found: dict[str, set[str]] = {}
    for package in read_lock(project_dir):
        owner = package.get("name")
        if not owner or canonical_name(owner) not in present or not _applies(package.get("markers")):
            continue
        for dependency, spec in (package.get("dependencies") or {}).items():
            key = canonical_name(dependency)
            if key not in targets or key == canonical_name(owner):
                continue
            for entry in (spec if isinstance(spec, list) else [spec]):
                if isinstance(entry, dict) and (entry.get("optional") or not _applies(entry.get("markers"))):
                    continue
                found.setdefault(key, set()).add(owner)
    return {name: sorted(found.get(canonical_name(name), ())) for name in names}


def project_dependency_names(project_dir: str | Path) -> set[str]:
    """The canonical names of the packages the project's ``pyproject.toml`` lists itself, in either layout
    (``[tool.poetry.dependencies]`` or PEP 621 ``[project].dependencies``). Packages that are only in the lock, as
    something else's dependency, are not among them."""
    try:
        import tomllib
    except ImportError:    # Python 3.10
        import tomli as tomllib
    text = tomllib.loads((Path(project_dir) / "pyproject.toml").read_text())
    names = {canonical_name(n) for n in text.get("tool", {}).get("poetry", {}).get("dependencies", {})}
    for requirement in text.get("project", {}).get("dependencies", []):
        match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
        if match:
            names.add(canonical_name(match[1]))
    names.discard("python")
    return names


def _add_arguments(dist: metadata.Distribution, name: str, source: tuple[str, str | None]) -> tuple[tuple[str, ...], bool]:
    """What ``poetry add`` takes to record ``dist``, installed from ``source``, and whether it is an editable
    (develop) install."""
    kind, where = source
    if kind == "index":
        return (f"{name}=={dist.version}", ), False
    text = dist.read_text("direct_url.json")
    info = json.loads(text) if text else {}
    if kind == "directory":
        return (where, ), bool(info.get("dir_info", {}).get("editable"))
    if kind == "git":
        spec = f"git+{where}@{info['vcs_info'].get('commit_id', '')}"
        if info.get("subdirectory"):
            spec += f"#subdirectory={info['subdirectory']}"
        return (spec, ), False
    return (where, ), False


def _resolved(path: str, base: Path | None = None) -> str:
    p = Path(path)
    return str(((base / p) if base is not None and not p.is_absolute() else p).resolve())


def _installed_source(dist: metadata.Distribution) -> tuple[str, str | None]:
    """Where a distribution was installed from, from its ``direct_url.json``: ``("index", None)``, or a kind
    (``directory``, ``git``, ``vcs``, ``file``, ``url``) and its location."""
    text = dist.read_text("direct_url.json")
    info = json.loads(text) if text else {}
    url = info.get("url", "")
    if not url:
        return "index", None
    local = url.startswith("file:")
    if "dir_info" in info:
        return "directory", _resolved(_path_from_url(url)) if local else url
    if "vcs_info" in info:
        return ("git" if info["vcs_info"].get("vcs") == "git" else "vcs"), url
    return ("file", _resolved(_path_from_url(url))) if local else ("url", url)


def _locked_source(package: Mapping, project_dir: Path) -> tuple[str, str | None]:
    """Where ``poetry.lock`` takes a package from, in the terms of :func:`_installed_source`. A package without a
    source, or from a named index such as test-pypi (``legacy``), comes from an index."""
    source = package.get("source") or {}
    kind, url = source.get("type"), source.get("url")
    if kind in (None, "legacy"):
        return "index", None
    if kind in ("directory", "file") and url:
        return kind, _resolved(url, project_dir)
    return kind, url


def _installed_commit(dist: metadata.Distribution) -> str | None:
    text = dist.read_text("direct_url.json")
    info = json.loads(text) if text else {}
    return info.get("vcs_info", {}).get("commit_id") or None


def _same_commit(a: str, b: str) -> bool:
    """Whether two commit ids name the same commit; either may be abbreviated."""
    a, b = a.lower(), b.lower()
    return a.startswith(b) or b.startswith(a)


def short_commit(commit: str | None) -> str:
    return (commit or "?")[:12]


def describe_source(source: tuple[str, str | None]) -> str:
    kind, where = source
    return "the package index" if kind == "index" else f"{kind} {where}"
