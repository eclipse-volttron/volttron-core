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
"""What the server does when the current Python environment no longer matches the packages recorded for this
VOLTTRON instance (the poetry project in ``$VOLTTRON_HOME``).

Every poetry operation the platform runs brings the environment back to the project, so a package changed with pip
after the first start would be changed back silently by the next ``vctl install``. At start the server instead
compares the two (:func:`volttron.server.environment.find_drift`) and either records the environment in the project
or refuses to start:

* a compatible upgrade is recorded, and so is the removal of a package nothing else needs;
* a downgrade, a different source (a directory, file or git install in place of the index's copy, or the other way
  round) or a git package at another commit is recorded only with ``--accept-env-changes``, because it can bring
  back a vulnerability that was fixed;
* a package that is missing but required by another is restored only with ``--repair-missing``, which makes the
  environment match the project, the opposite of ``--accept-env-changes``; the two can be given together;
* changes that conflict with each other or with a package's requirements never are: poetry cannot lock them.

Recording a change is ``poetry add`` or ``poetry remove`` with ``--lock``, so poetry itself edits the project and
decides whether the result is consistent. The project's files are restored if it is not.
"""
from __future__ import annotations

import logging
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Iterable

from volttron.server.environment import (Drift, canonical_name, find_drift, locked_dependents, poetry_command,
                                         poetry_environment, project_dependency_names)

_log = logging.getLogger(__name__)

ACCEPT_FLAG = "--accept-env-changes"
REPAIR_FLAG = "--repair-missing"


class EnvironmentChangesRefused(RuntimeError):
    """The environment differs from what this VOLTTRON instance records in a way that needs a decision, or that
    poetry cannot record. The message says what and how to proceed."""


@dataclass
class Plan:
    """What to do about each difference: record it (``adopt``), drop the package from the project (``drop``),
    restore it into the environment (``repair``), or ``blocked`` (the difference and what it needs)."""
    adopt: list[Drift] = field(default_factory=list)
    drop: list[Drift] = field(default_factory=list)
    repair: list[Drift] = field(default_factory=list)
    blocked: list[tuple[Drift, str]] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.adopt or self.drop or self.repair or self.blocked)


def plan_changes(drifts: Iterable[Drift], dependents: dict[str, list[str]], accept: bool = False,
                 repair: bool = False) -> Plan:
    """Sort the differences by what they need. ``dependents`` maps each missing package to the installed packages
    that require it."""
    plan = Plan()
    for drift in drifts:
        if drift.kind == "upgrade":
            plan.adopt.append(drift)
        elif drift.kind == "missing":
            if repair:
                plan.repair.append(drift)
            elif dependents.get(drift.name):
                plan.blocked.append((drift, f"required by {', '.join(dependents[drift.name])}; {REPAIR_FLAG} "
                                     f"installs {drift.locked_version} again"))
            else:
                plan.drop.append(drift)
        elif accept:
            plan.adopt.append(drift)
        else:
            plan.blocked.append((drift, f"{ACCEPT_FLAG} keeps {drift.installed()} and records it"))
    return plan


def _how_to_proceed(blocked: list[tuple[Drift, str]]) -> str:
    changed = any(drift.kind != "missing" for drift, _ in blocked)
    missing = any(drift.kind == "missing" for drift, _ in blocked)
    lines = ["How to go on:"]
    if changed:
        lines.append(f"* To keep the current Python environment as it is and record it for this VOLTTRON instance, "
                     f"start with {ACCEPT_FLAG}.")
    if missing:
        lines.append(f"* To install the missing packages again, as this VOLTTRON instance records them, start with "
                     f"{REPAIR_FLAG}.")
    if changed and missing:
        lines.append(f"* The two flags work in opposite directions: {ACCEPT_FLAG} changes what this VOLTTRON "
                     f"instance records to match the environment, and {REPAIR_FLAG} changes the environment to "
                     f"match what the instance records. Neither implies the other. To keep the environment's "
                     f"versions, sources and commits and also install the missing packages again, start with "
                     f"{ACCEPT_FLAG} {REPAIR_FLAG}.")
    lines.append("* To undo the changes instead, put the recorded versions back: vctl install-lib "
                 "<package>==<version>, or install the same package from the same source.")
    lines.append("Change platform packages with vctl install-lib, so that what this VOLTTRON instance records follows "
                 "them.")
    return "\n".join(lines)


def refusal_report(project_dir: Path, plan: Plan) -> str:
    """The message for a refused start: what needs a decision, what would be done anyway, and how to go on."""
    blocked = "\n".join(f"  {drift.kind:9} {drift.describe()} ({reason})" for drift, reason in plan.blocked)
    parts = [f"The current Python environment ({sys.prefix}) differs from the packages recorded for this VOLTTRON "
             f"instance ({project_dir / 'pyproject.toml'}, poetry.lock), and the server will not start until you "
             f"decide what to do about it. Packages changed with pip, or removed, would be changed back by the next "
             f"vctl install, and a downgrade or a different source can bring back a vulnerability that was fixed.",
             f"Needs a decision:\n{blocked}"]
    anyway = ([f"  {drift.kind:9} {drift.describe()} (recorded)" for drift in plan.adopt]
              + [f"  {drift.kind:9} {drift.describe()} (dropped from the record; nothing requires it)"
                 for drift in plan.drop])
    if anyway:
        parts.append("Also done when the server starts (nothing has been changed yet):\n"
                     + "\n".join(anyway))
    parts.append(_how_to_proceed(plan.blocked))
    return "\n".join(parts)


def _poetry(project_dir: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(poetry_command("--directory", project_dir.as_posix(), *args, "--no-interaction"),
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, env=poetry_environment())


def _poetry_output(result: subprocess.CompletedProcess) -> str:
    return "\n".join(part.strip() for part in (result.stderr, result.stdout) if part and part.strip())


def _record(project_dir: Path, adopt: list[Drift], drop: list[Drift]):
    """Record the changes in the project with poetry, restoring its files if poetry cannot (a conflict, or a
    package index it cannot reach). The files as they were stay as ``pyproject.toml.bak`` and ``poetry.lock.bak``."""
    files = [project_dir / "pyproject.toml", project_dir / "poetry.lock"]
    backups = [f.with_name(f.name + ".bak") for f in files]
    for file, backup in zip(files, backups):
        if file.exists():
            shutil.copy2(file, backup)
    commands = []
    direct = project_dependency_names(project_dir)
    removable = [d.name for d in drop if canonical_name(d.name) in direct]
    if removable:
        commands.append(("remove", "--lock", *removable))
    for editable in (False, True):
        args = [arg for d in adopt if d.editable == editable for arg in d.add]
        if args:
            commands.append(("add", "--lock", *(("--editable", ) if editable else ()), *args))
    failure = None
    for command in commands:
        result = _poetry(project_dir, *command)
        if result.returncode != 0:
            failure = f"poetry {' '.join(command)} failed:\n{_poetry_output(result)}"
            break
    if failure:
        for file, backup in zip(files, backups):
            if backup.exists():
                shutil.copy2(backup, file)
        raise EnvironmentChangesRefused(
            "The changes to the environment cannot be recorded for this VOLTTRON instance, whose pyproject.toml "
            "and poetry.lock were left as they were. Either they conflict with each other or with the requirements "
            "of other packages, or poetry cannot reach a package index (recording a change needs one).\n"
            f"{failure}")


def _restore(project_dir: Path):
    result = _poetry(project_dir, "install", "--no-root")
    if result.returncode != 0:
        raise EnvironmentChangesRefused("The missing packages could not be installed as this VOLTTRON instance "
                                        "records them (installing needs a package index or poetry's cache):\n"
                                        f"{_poetry_output(result)}")


def reconcile_environment(project_dir: str | Path,
                          accept: bool = False,
                          repair: bool = False,
                          distributions: Iterable[metadata.Distribution] | None = None) -> Plan:
    """Bring what this VOLTTRON instance records and the current Python environment together at start, as described
    in the module docstring. Returns what was done. Raises :class:`EnvironmentChangesRefused` if something needs a
    decision or cannot be recorded; the project and the environment are then as they were (apart from a
    ``--repair-missing`` that failed part way)."""
    project_dir = Path(project_dir)
    distributions = list(metadata.distributions()) if distributions is None else list(distributions)
    try:
        drifts = find_drift(project_dir, distributions)
    except (OSError, ValueError) as e:
        _log.warning(f"cannot compare the current Python environment with the packages recorded for this VOLTTRON "
                     f"instance: {project_dir / 'poetry.lock'}: {e}")
        return Plan()
    if not drifts:
        return Plan()
    missing = [d.name for d in drifts if d.kind == "missing"]
    plan = plan_changes(drifts, locked_dependents(project_dir, missing, distributions) if missing else {}, accept,
                        repair)
    if plan.blocked:
        raise EnvironmentChangesRefused(refusal_report(project_dir, plan))
    for drift in plan.adopt:
        _log.warning(f"Recording a change to the environment for this VOLTTRON instance: {drift.describe()}")
    for drift in plan.drop:
        _log.warning(f"Dropping a package nothing needs from what this VOLTTRON instance records: {drift.describe()}")
    if plan.adopt or plan.drop:
        _record(project_dir, plan.adopt, plan.drop)
    if plan.repair:
        for drift in plan.repair:
            _log.warning(f"Installing a missing package as this VOLTTRON instance records it: {drift.describe()}")
        _restore(project_dir)
    return plan
