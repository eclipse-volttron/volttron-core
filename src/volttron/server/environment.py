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
from importlib import metadata
from pathlib import Path
from typing import Iterable, Mapping
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

# The Monolithic VOLTTRON meta-package: never a dependency of the platform's project.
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


# The poetry operations that bring the environment back to the platform's project.
_RESTORING = "the next vctl install, install-lib or remove"


def environment_drift(project_dir: str | Path,
                      distributions: Iterable[metadata.Distribution] | None = None) -> list[str]:
    """Where the environment differs from the platform's project (``poetry.lock``), as one message per package.

    Every poetry operation the platform runs brings the environment back to the project, so a package changed with
    pip after the first start is changed back silently by the next agent install. Two kinds of difference count:
    where a package comes from (the index, a directory, a file, a git repository), compared with where it was
    installed from; and, for packages from an index or a file, the version. A directory or git package's version
    follows its checkout and is not compared. Packages whose markers do not apply here are skipped, and packages
    installed but not in the project are left alone, as poetry leaves them. Never raises: an unreadable lock file is
    reported as a message.
    """
    from packaging.markers import InvalidMarker, Marker
    from packaging.version import InvalidVersion, Version
    try:
        import tomllib
    except ImportError:    # Python 3.10
        import tomli as tomllib

    lock = Path(project_dir) / "poetry.lock"
    if not lock.is_file():
        return []
    try:
        packages = tomllib.loads(lock.read_text()).get("package", [])
    except (OSError, ValueError) as e:
        return [f"cannot compare the environment with the platform's project: {lock}: {e}"]
    installed: dict[str, metadata.Distribution] = {}
    for dist in (metadata.distributions() if distributions is None else distributions):
        name = dist.metadata["Name"]
        if name:
            installed.setdefault(canonical_name(name), dist)

    def same(a: str, b: str) -> bool:
        try:
            return Version(a) == Version(b)
        except InvalidVersion:
            return a == b

    messages = []
    for package in packages:
        markers = package.get("markers")
        if isinstance(markers, str) and markers:
            try:
                if not Marker(markers).evaluate():
                    continue
            except InvalidMarker:
                pass
        name, locked = package.get("name"), package.get("version")
        if not name or not locked:
            continue
        dist = installed.get(canonical_name(name))
        if dist is None:
            messages.append(f"{name} {locked} is in the platform's project but not installed; {_RESTORING} "
                            "installs it")
            continue
        here, there = _installed_source(dist), _locked_source(package, Path(project_dir))
        if here != there:
            messages.append(f"{name} is installed from {_describe(here)} but the platform's project records it from "
                            f"{_describe(there)}; {_RESTORING} replaces it. Change platform packages with vctl "
                            "install-lib.")
        elif there[0] in ("index", "file", "url") and not same(dist.version, locked):
            messages.append(f"{name} is {dist.version} in the environment but {locked} in the platform's project; "
                            f"{_RESTORING} changes it back. Change platform packages with vctl install-lib.")
    return messages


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


def _describe(source: tuple[str, str | None]) -> str:
    kind, where = source
    return "the package index" if kind == "index" else f"{kind} {where}"
