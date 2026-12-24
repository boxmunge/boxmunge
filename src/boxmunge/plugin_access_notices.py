# SPDX-License-Identifier: Apache-2.0
"""Project historical access messages onto the current consent choices."""
import os
import re

import yaml

from boxmunge import plugin_policy
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import open_dir_beneath

RECORD = 'plugin-access-migrated'


def recorded_notices(paths):
    """What the 0.13.1 migration of older plugin grants left for the operator. That
    release wrote the record; nothing changes it, and no record means no notices."""
    try:
        directory = open_dir_beneath(paths.root, ['state'])
    except FileNotFoundError:
        return []
    try:
        fd = open_regular_nofollow(paths.state.joinpath(RECORD).relative_to(paths.state), os.O_RDONLY, dir_fd=directory)
    except FileNotFoundError:
        return []
    finally:
        os.close(directory)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        if st.st_uid != plugin_policy.OWNER or st.st_mode & 0o022:
            raise ValueError(f'state/{RECORD} must belong to root, without group or other write permission.')
        body = stream.read(plugin_policy.MAX_BYTES + 1)
    try:
        doc = yaml.safe_load(body.decode('utf-8')) if len(body) <= plugin_policy.MAX_BYTES else None
    except (yaml.YAMLError, UnicodeError, RecursionError) as exc:
        raise ValueError(f'state/{RECORD} could not be parsed as UTF-8 YAML.') from exc
    notices = doc.get('notices') if isinstance(doc, dict) else None
    if not isinstance(notices, list) or any(not isinstance(line, str) for line in notices):
        raise ValueError(f'state/{RECORD} is not a valid record.')
    return notices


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
            # The projects the migration narrowed: every current project when it wrote a "*"
            # entry, otherwise the projects with migrated entries of their own. A project
            # registered later and covered by an operator's "*" is not legacy.
            if getattr(box.entries.get('*', {}).get(plugin), 'origin', '').startswith('migrated'):
                targets, settled = set(projects), bool(projects)
            else:
                targets = {project for project in projects if getattr(
                    box.entries.get(project, {}).get(plugin), 'origin', '').startswith('migrated')}
                settled = True                    # none left (all removed) counts as satisfied
            if settled and all(flags.permits_sensitive(project, plugin, read)
                               for project in targets for read in ('project.logs', 'security.project')):
                _, separator, remaining = line.partition(' Legacy operate')
                if separator:
                    result.append(f'INFO: {plugin}: legacy operate{remaining}')
                continue
        missing = re.match(r'WARNING: (\S+): grant on nonexistent project (\S+) not migrated;', line)
        if missing and missing[2] not in projects and missing[1] not in box.entries.get(missing[2], {}):
            # A project that is still absent leaves nothing to fix, whatever "*" grants: information,
            # not a standing warning. Once it exists, health resolves the line from its consent.
            line = line.replace('WARNING:', 'INFO:', 1)
        result.append(line)
    return result


def waiting_consent(project, plugin):
    return (f'plugin-consent/{project}.json waits for plugin {plugin} to be installed; '
            f'to drop this consent, remove {plugin} from plugins.allow in the project manifest '
            f'and redeploy {project}.')
