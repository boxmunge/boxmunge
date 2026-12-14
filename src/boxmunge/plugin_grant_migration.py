# SPDX-License-Identifier: Apache-2.0
"""One-time conversion of legacy grants without rewriting registrations."""
import hashlib
import os
from pathlib import Path
import re

import yaml

from boxmunge import plugin_policy
from boxmunge.fileutil import atomic_write_bytes, exclusive_lock
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import open_dir_beneath
from boxmunge.paths import InvalidProjectName, validate_project_name
from boxmunge.plugin_access import BoxConsent, ConsentEntry, consent_lock
from boxmunge.plugin_consent_snapshot import _read, publish
from boxmunge.plugin_grant_map import registration
from boxmunge.plugin_root_flags import RootFlags
from boxmunge.plugin_store import PluginStore
from boxmunge.project_registry import load_registered_projects, read_only_registry

MARKER = 'plugin-access-migrated'


def _source(paths):
    store = PluginStore(paths, owner=plugin_policy.OWNER)
    parent = plugin_policy._open_config(paths)
    try:
        try:
            fd = open_regular_nofollow(Path('plugins.yml'), os.O_RDONLY, dir_fd=parent)
        except FileNotFoundError:
            return 'absent', {}
    finally:
        os.close(parent)
    with os.fdopen(fd, 'rb') as source:
        entries = store.read(fd=source.fileno())
        source.seek(0)
        body = source.read(128 * 1024 + 1)
        if len(body) > 128 * 1024:
            raise ValueError('Plugin registrations exceed 128 KiB.')
    return 'sha256:' + hashlib.sha256(body).hexdigest(), entries


def _plan(plugins, projects):
    entries, security, lines = {}, set(), []
    for name, plugin in sorted(plugins.items()):
        raw = plugin.registration()
        registration(raw['grant'], raw.get('all'), role=(plugin.release or {}).get('role', 'ui'))
        if type(plugin.security_view) is not bool:
            raise ValueError(f'Invalid security_view for {name}.')
        named, default = raw['grant'], raw.get('all')
        exceptions = 'observe' in named.values()
        for project in sorted(named.keys() - projects):
            lines.append(f'WARNING: {name}: grant on nonexistent project {project} not migrated; '
                         'add explicit consent after registering the project.')
        if default == 'operate' and not exceptions:
            entries.setdefault('*', {})[name] = ConsentEntry('manage', 'migrated from 0.13.0 all-projects operate')
            lines.append(f'WARNING: {name}: migrated all-projects operate to root "*": manage; '
                         'this includes future projects.')
        else:
            origin = ('migrated from 0.13.0 all-projects operate (expanded: a named observe exception exists)'
                      if default == 'operate' else 'migrated from 0.13.0 all-projects observe')
            if default:
                for project in sorted(projects):
                    tier = named.get(project, default)
                    entries.setdefault(project, {})[name] = ConsentEntry('manage' if tier == 'operate' else tier, origin)
                lines.append(f'{name}: expanded all-projects {default} over {len(projects)} existing projects.')
            if default == 'observe':
                lines.append(f'WARNING: {name}: future projects need explicit consent; to restore all-projects observe, '
                             f'run `sudo boxmunge-server plugin access add {name} --project "*" --level observe`.')
            if default == 'operate':
                lines.append(f'WARNING: {name}: future projects are not auto-covered because a named observe exception exists; '
                             f'after removing the exception reasoning, run `sudo boxmunge-server plugin access add {name} '
                             '--project "*" --level manage`.')
            for project, tier in sorted(named.items()):
                if project in projects:
                    entries.setdefault(project, {})[name] = ConsentEntry(
                        'manage' if tier == 'operate' else tier,
                        origin if default == 'operate' else 'migrated from 0.13.0 named grant')
        if plugin.security_view:
            if default == 'operate' and not exceptions:
                security.add(name)
                lines.append(f'{name}: migrated security flag; every use needs a passkey.')
            else:
                lines.append(f'WARNING: security_view for {name} not migrated: it only allowed viewing; '
                             'the new flag also allows ending sessions; '
                             f'run `plugin access security {name} on` to opt in')
        migrated_tiers = {values[name].tier for values in entries.values() if name in values}
        if migrated_tiers:
            narrowing = ('legacy observe included project.logs and security.project; these now need '
                         f'`plugin access sensitive add {name} --read logs --project <p>` or '
                         f'`plugin access sensitive add {name} --read security --project <p>`, respectively.')
            if 'manage' in migrated_tiers:
                from boxmunge.api.actions import build_registry
                from boxmunge.api.principal import Tier
                refused = sorted(action.name for action in build_registry().actions()
                                 if action.name.startswith('project.')
                                 and action.tier in {Tier.OPERATE, Tier.GOVERN}
                                 and 'project' in action.params.get('required', [])
                                 and action.name not in plugin_policy.ACTION_TIERS)
                narrowing += ' Legacy operate no longer enables ' + ', '.join(refused) + '; manage refuses these operations.'
            lines.append(f'WARNING: {name}: legacy access narrowed: {narrowing}')
    return entries, security, lines


def _completion(paths):
    """Only an absent record means migration has not completed."""
    try:
        directory = open_dir_beneath(paths.root, ['state'])
    except FileNotFoundError:
        return None
    try:
        try:
            body = _read(directory, MARKER, plugin_policy.MAX_BYTES, root_owned=True)
        except FileNotFoundError:
            return None
    finally:
        os.close(directory)
    try:
        doc = yaml.safe_load(body.decode('utf-8'))
    except (yaml.YAMLError, UnicodeError, RecursionError) as exc:
        raise ValueError(f'{MARKER} could not be parsed as UTF-8 YAML.') from exc
    if (not isinstance(doc, dict) or set(doc) != {'source_revision', 'notices'}
            or not isinstance(doc['source_revision'], str)
            or not re.fullmatch(r'absent|sha256:[0-9a-f]{64}', doc['source_revision'])
            or not isinstance(doc['notices'], list)
            or any(not isinstance(line, str) for line in doc['notices'])):
        raise ValueError(f'Invalid {MARKER} completion record.')
    return doc


def _publish_project(paths, project):
    """Skip only an inadmissible legacy name or an absent deploy record."""
    try:
        validate_project_name(project)
    except InvalidProjectName as exc:
        return f'WARNING: {project}: consent snapshot skipped: {exc}'
    try:
        directory = open_dir_beneath(paths.root, ['state', 'deploy'])
    except FileNotFoundError:
        directory = None
    missing = directory is None
    if directory is not None:
        try:
            try:
                os.stat(project + '.json', dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                missing = True
        finally:
            os.close(directory)
    if missing:
        return f'{project}: no active release; custom consent starts empty until its first deploy'
    publish(paths, project)
    return None


def migration_notices(paths):
    """Retain skipped grants and deliberate narrowings for health and operators."""
    doc = _completion(paths)
    return doc['notices'] if doc is not None else []


def migrate_grants(paths) -> list[str]:
    """Publish active projects before committing access and completion separately.

    A crash before completion repeats publications and idempotent flag
    additions. The registration lock keeps the source revision stable. Separate
    store locks retain concurrent operator consent changes.
    """
    if os.geteuid() != plugin_policy.OWNER:
        raise PermissionError('Plugin grant migration needs root.')
    with exclusive_lock(paths.config / 'plugins.lock'):
        if _completion(paths) is not None:
            return []
        revision, plugins = _source(paths)
        doc = plugin_policy._read_document(paths, 'plugin-access.yml')
        if doc is not None:
            BoxConsent._from_document(doc)
        with read_only_registry():
            projects = load_registered_projects(paths) - plugins.keys()
        entries, security, lines = _plan(plugins, projects)
        for project in sorted(projects):
            notice = _publish_project(paths, project)
            if notice:
                lines.append(notice)
        marker_body = yaml.safe_dump({'source_revision': revision, 'notices': lines}, sort_keys=True).encode()
        if len(marker_body) > plugin_policy.MAX_BYTES:
            raise ValueError('Plugin migration notices exceed 64 KiB; access was not enabled.')
        for plugin in sorted(security):
            RootFlags.set_security(paths, plugin, True)
        with consent_lock(paths):
            current = BoxConsent._load(paths, initialize_missing=True)
            merged = {project: dict(values) for project, values in current.entries.items()}
            for project, values in entries.items():
                for plugin, entry in values.items():
                    # A pre-existing root choice is authoritative.
                    merged.setdefault(project, {}).setdefault(plugin, entry)
            result = BoxConsent.of(merged)
            doc = {'version': 1, 'entries': {
                project: {plugin: {'tier': entry.tier, 'origin': entry.origin} for plugin, entry in values.items()}
                for project, values in result.entries.items()}}
            body = yaml.safe_dump(doc, sort_keys=True).encode()
            if len(body) > plugin_policy.MAX_BYTES:
                raise ValueError('Migrated plugin consent exceeds 64 KiB; access was not enabled.')
            atomic_write_bytes(paths.config / 'plugin-access.yml', body, mode=0o644,
                               owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)
            atomic_write_bytes(paths.state / MARKER, marker_body, mode=0o644,
                               owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)
        return lines


def upgrade_access(paths, version):
    """The apply fallback also covers a fingerprint-skipped installer."""
    from boxmunge.release_version import semver_precedence
    if semver_precedence(version.split('+', 1)[0])[0] < (0, 13, 1):
        return
    from boxmunge.commands.upgrade_steps import UpgradeGateError
    from boxmunge.state import StateError
    try:
        for line in migrate_grants(paths):
            print(line)
    except (OSError, ValueError, StateError) as exc:
        raise UpgradeGateError(f'Plugin access migration failed before activation: {exc}') from exc


if __name__ == '__main__':
    import sys
    from boxmunge.paths import BoxPaths
    if len(sys.argv) != 2:
        raise SystemExit('Use plugin_grant_migration BOX_ROOT.')
    for line in migrate_grants(BoxPaths(Path(sys.argv[1]))):
        print(line)
