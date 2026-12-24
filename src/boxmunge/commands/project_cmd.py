# SPDX-License-Identifier: Apache-2.0
"""project-add, project-list — manage the project allowlist.

For destructive removal (containers + files + registry), use project-delete.
"""

import json
import sys

from boxmunge.commands.argv import parse_args
from boxmunge.git_target import recorded_target
from boxmunge.log import log_operation
from boxmunge.paths import BoxPaths
from boxmunge.plugin_name_reuse import print_project_name_reuse_notices
from boxmunge.state import StateError
from boxmunge.project_registry import (
    ProjectRegistryError, add_project, load_registered_projects,
)


def cmd_project_add(args: list[str]) -> None:
    """Register a project name on this server."""
    parsed = parse_args("project-add", args, min_positional=1, max_positional=1)
    name = parsed.positional[0]
    paths = BoxPaths()
    try:
        enrolled = add_project(name, paths)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    log_operation("project-add", "Project registered", paths, project=name)
    print(f"Project '{name}' registered.")
    print_project_name_reuse_notices(paths, name)
    if not enrolled:
        sys.exit(1)


def _git_suffix(name: str, paths: BoxPaths) -> str:
    """" (git: deploy/uat/manifest.yml)" for a project with a non-default
    manifest path, else nothing. A bad record raises StateError."""
    target = recorded_target(paths, name)
    return "" if target.is_default else f" (git: {target.manifest})"


def cmd_project_list(args: list[str]) -> None:
    """List all registered project names."""
    as_json = parse_args("project-list", args, flags={"--json"}).has("--json")
    paths = BoxPaths()
    try:
        projects = sorted(load_registered_projects(paths))
    except ProjectRegistryError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
    if not projects and not as_json:
        print("No projects registered. Use 'project-add <name>' to register one.")
        return
    if not print_projects(projects, paths, as_json):
        sys.exit(1)


def print_projects(projects: list[str], paths: BoxPaths, as_json: bool) -> bool:
    """The names as project-list shows them. False when a record was unreadable."""
    if as_json:
        print(json.dumps({"projects": projects}))
        return True
    failed = False
    for name in projects:
        try:
            print(name + _git_suffix(name, paths))
        except StateError as e:
            print(name)
            print(f"ERROR: {name}: {e}", file=sys.stderr)
            failed = True
    return not failed
