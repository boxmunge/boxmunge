# SPDX-License-Identifier: Apache-2.0
"""Which projects exist, and whether each has been deployed.

One classification every fleet operation shares. A project is:

- AWAITING: registered or created, never deployed (no manifest, no record of
  a deployment). Nothing to scan, back up or watch.
- DEPLOYED: its manifest is there (a link counts, even a dangling one: whether
  it reads is for the per-project boundary to report).
- DAMAGED: no manifest, yet deploy, scan or health state shows it was
  deployed. It still has data and maybe containers, so it is never skipped:
  fleet operations visit it, report it, and finish with a failing result.

A deploy record is evidence only when it records a deploy (`current_ref`):
staging registers the project's ID there too, so a project only ever staged
has a record and no manifest, and is AWAITING (status shows it as staged).
A record that cannot be read may hold a deploy, so it counts as evidence.
"""

from __future__ import annotations

import os
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.paths import InvalidProjectName
from boxmunge.state import StateError, read_state
from boxmunge.cmd_hint import cmd_hint

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


class Inventory(Enum):
    AWAITING = "awaiting first deploy"
    DEPLOYED = "deployed"
    DAMAGED = "damaged"


def classify(name: str, paths: BoxPaths) -> Inventory:
    """The project's inventory state. A name with no directory is AWAITING
    here: a removal that did not finish is project_registry.unfinished_removals."""
    project_dir = paths.projects / name
    if not project_dir.is_dir():
        return Inventory.AWAITING
    if os.path.lexists(project_dir / "manifest.yml"):
        return Inventory.DEPLOYED
    try:
        evidence = (paths.project_scan_state(name), paths.project_health_state(name))
        deploy_record = paths.project_deploy_state(name)
    except InvalidProjectName:
        return Inventory.AWAITING   # no state can be kept under such a name
    if _records_a_deploy(deploy_record) or any(os.path.lexists(f) for f in evidence):
        return Inventory.DAMAGED
    return Inventory.AWAITING


def _records_a_deploy(deploy_record) -> bool:
    try:
        return "current_ref" in read_state(deploy_record)
    except StateError:
        return True


def known_deployed(names, paths: BoxPaths) -> list[str]:
    """Those of `names` that are deployed or damaged, sorted."""
    return sorted(n for n in names if classify(n, paths) is not Inventory.AWAITING)


def damaged_among(names, paths: BoxPaths) -> list[str]:
    return sorted(n for n in names if classify(n, paths) is Inventory.DAMAGED)


def project_dirs(paths: BoxPaths) -> list[Path]:
    """Every directory under projects/ (BoxPaths.project_entries), sorted.
    That leaves out the self-test's, there only while `self-test` runs, and
    the plugin publication area: neither is a project, so no listing, fleet
    loop or health check counts them. Empty when there is no projects
    directory; a projects/ that is not a directory raises."""
    if not paths.projects.exists():
        return []
    return sorted(d for d in paths.project_entries() if d.is_dir())


def project_dir_names(paths: BoxPaths) -> list[str]:
    """Every project directory (project_dirs) that is deployed or damaged, sorted."""
    return known_deployed((d.name for d in project_dirs(paths)), paths)


def damaged_detail(name: str) -> str:
    return (f"deployed before, but its manifest.yml is missing (or links to nothing); "
            f"upload a new bundle and run `{cmd_hint('prod-deploy ' + name)}`, or restore the "
            f"manifest from a backup")
