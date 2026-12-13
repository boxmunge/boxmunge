# SPDX-License-Identifier: Apache-2.0
"""Name-reuse notices describe retained project and root consent."""
import sys

from boxmunge.plugin_root_flags import RootFlags
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_consent_snapshot import SnapshotUnavailable, read_snapshot, snapshot_projects


def projects_naming_plugin(paths, plugin):
    """Include named and wildcard snapshot consent that would cover this name."""
    projects = set(BoxConsent.entries_naming_plugin(paths, plugin))
    for project in snapshot_projects(paths):
        try:
            _, consent = read_snapshot(paths, project)
        except SnapshotUnavailable as exc:
            print(f"Skipping consent snapshot: {exc}", file=sys.stderr)
            continue
        if plugin in consent.allow or consent.wildcard is not None:
            projects.add(project)
    return sorted(projects)


def _names(projects):
    return ", ".join("all projects (*)" if project == "*" else project for project in projects)


def _flag_notice(paths, plugin):
    references = RootFlags.entries_naming_plugin(paths, plugin)
    if references["sensitive"]:
        print(f"Root sensitive-read flags for plugin {plugin}: {_names(references['sensitive'])}.")
    if references["security"]:
        print(f"Root security flag for plugin {plugin} is enabled.")


def existing_consent_notice(paths, plugin):
    _flag_notice(paths, plugin)
    projects = projects_naming_plugin(paths, plugin)
    if projects:
        print(f"Existing consent for plugin {plugin}: {_names(projects)}. "
              "Installing this name makes that consent effective within box policy.")


def removal_consent_notice(paths, plugin):
    _flag_notice(paths, plugin)
    RootFlags.clear_plugin(paths, plugin)
    BoxConsent.create_empty(paths)
    projects = projects_naming_plugin(paths, plugin)
    if projects:
        print(f"Projects that still name plugin {plugin}: {_names(projects)}. "
              "Its box entries are removed; project snapshots retain consent until redeployment.")
    for project in BoxConsent.entries_naming_plugin(paths, plugin):
        BoxConsent.remove(paths, project, plugin)
