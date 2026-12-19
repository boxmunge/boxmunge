# SPDX-License-Identifier: Apache-2.0
"""Project coverage in the plugin catalogue comes from live decisions."""
from boxmunge.api.plugin_permissions import OPERATION_NEEDS, enforce
from boxmunge.api.principal import Tier
from boxmunge.api.result import ActionError
from boxmunge.plugin_policy import AccessUnavailable, UI_ROLE_OPERATIONS
from boxmunge.project_registry import load_registered_projects


def entry_for(paths, grant, action):
    projects = {}
    if 'project' in action.params.get('required', []):
        for project in sorted(load_registered_projects(paths)):
            try:
                enforce(paths, grant, action.name, {'project': project})
            except ActionError as exc:
                if isinstance(exc.__cause__, AccessUnavailable):
                    raise
                continue
            need = OPERATION_NEEDS.get(action.name)
            projects[project] = ('manage' if need and need.kind == 'platform_action' else
                                 'operate' if need and need.kind == 'app_action' else 'observe')
        if not projects:
            return None
    else:
        try:
            enforce(paths, grant, action.name, {})
        except ActionError as exc:
            if isinstance(exc.__cause__, AccessUnavailable):
                raise
            return None
    entry = action.catalog_entry()
    entry.update(project_tiers=projects, effective_tier=(
        'operate' if action.name in UI_ROLE_OPERATIONS and action.tier is Tier.OPERATE else next(iter(projects.values()), 'observe')))
    return entry
