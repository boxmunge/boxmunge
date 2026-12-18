# SPDX-License-Identifier: Apache-2.0
"""Project historical access messages onto the current consent choices."""
import re


def current_notices(notices, *, box, flags, projects):
    """Hide completed recommendations without rewriting their stored history."""
    result = []
    for line in notices:
        future = re.match(r'WARNING: (\S+): future projects (need explicit consent|are not auto-covered)', line)
        if future:
            entry = box.entries.get('*', {}).get(future[1])
            if entry is not None and (future[2] == 'need explicit consent' or entry.tier == 'manage'):
                continue
        security = re.match(r'WARNING: security_view for (\S+) not migrated:', line)
        if security and flags is not None and security[1] in flags.security:
            continue
        narrowed = re.match(r'WARNING: (\S+): legacy access narrowed:', line)
        if narrowed and flags is not None:
            plugin = narrowed[1]
            # Only the projects the migration narrowed: a project registered later and covered
            # by "*" is not legacy and must not keep the note alive.
            targets = {project for project in projects
                       if getattr(box.entries.get(project, {}).get(plugin), 'origin', '').startswith('migrated')}
            # No narrowed project left (all removed) counts as satisfied too.
            if all(flags.permits_sensitive(project, plugin, read)
                               for project in targets for read in ('project.logs', 'security.project')):
                _, separator, remaining = line.partition(' Legacy operate')
                if separator:
                    result.append(f'INFO: {plugin}: legacy operate{remaining}')
                continue
        missing = re.match(r'WARNING: (\S+): grant on nonexistent project (\S+) not migrated;', line)
        if missing:
            plugin, project = missing[1], missing[2]
            if project in projects and plugin in box.entries.get(project, {}):
                continue
            # A project that never appears leaves nothing to fix: information, not a standing warning.
            line = line.replace('WARNING:', 'INFO:', 1)
        result.append(line)
    return result


def waiting_consent(project, plugin):
    return (f'plugin-consent/{project}.json waits for plugin {plugin} to be installed; '
            f'to drop this consent, remove {plugin} from plugins.allow in the project manifest '
            f'and redeploy {project}.')
