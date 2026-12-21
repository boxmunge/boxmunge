# SPDX-License-Identifier: Apache-2.0
"""Describe root-held access inherited by a newly registered project name."""
import sys

from boxmunge.paths import validate_storage_project_name
from boxmunge.plugin_access import AUTO_JOIN_ORIGIN, BoxConsent
from boxmunge.plugin_policy import AccessUnavailable
from boxmunge.plugin_root_flags import RootFlags


def project_name_reuse_notices(paths, project):
    """Return named box consent and sensitive-read flags that cover this project."""
    validate_storage_project_name(project)
    try:
        consent = BoxConsent.load(paths)
    except AccessUnavailable as exc:
        if not isinstance(exc.__cause__, FileNotFoundError):
            raise
        consent = BoxConsent()
    flags = RootFlags.load(paths)
    remedy = "Use `sudo boxmunge-server plugin access` to review or revoke this access."
    lines = []
    for scope in (project, "*"):
        for plugin, entry in sorted(consent.entries.get(scope, {}).items()):
            if scope == "*" and entry.tier == "observe" and entry.origin == AUTO_JOIN_ORIGIN:
                lines.append(f"The dashboard ({plugin}) can view project {project}, including its app "
                             "data, as it views every project. Only logs and security findings need "
                             "separate grants.")
                continue
            lines.append(f"Project {project} inherits config/plugin-access.yml entry "
                         f"{scope}: {plugin} ({entry.tier}). {remedy}")
    for plugin, reads in sorted(flags.sensitive.get(project, {}).items()):
        if reads:
            lines.append(f"Project {project} inherits config/plugin-root-flags.yml "
                         f"sensitive-read flags for {plugin}: {', '.join(sorted(reads))}. {remedy}")
    return lines


def print_project_name_reuse_notices(paths, project):
    """Print notices without turning an access-file error into a failed registration."""
    try:
        lines = project_name_reuse_notices(paths, project)
    except AccessUnavailable as exc:
        print(f"  NOTE: Cannot check retained plugin access for {project}: {exc}. "
              "Use `sudo boxmunge-server plugin access` to review or revoke access.",
              file=sys.stderr)
        return
    for line in lines:
        print(f"  NOTE: {line}")
