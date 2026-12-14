# SPDX-License-Identifier: Apache-2.0
"""Operator access choices use the consent stores' root-only locked mutations."""
import os

from boxmunge import plugin_policy, plugin_store
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.paths import validate_project_name, validate_storage_project_name
from boxmunge.plugin_access import BoxConsent, ConsentEntry, check_project
from boxmunge.plugin_consent_snapshot import read_snapshot, snapshot_projects, SnapshotUnavailable
from boxmunge.plugin_grant_migration import migration_notices
from boxmunge.plugin_root_flags import RootFlags
from boxmunge.project_registry import load_registered_projects, read_only_registry

SECURITY_SCOPE = ('The security flag covers all /v1/security/* views, supply_chain.summary and '
                  'supply_chain.project, and ending other sessions. Every use needs a passkey.')


def _show(paths, plugin):
    with read_only_registry():
        projects = load_registered_projects(paths)
    def scope(project):
        return project + (' [unregistered project]' if project != '*' and project not in projects else '')
    box, flags = BoxConsent.load(paths), RootFlags.load(paths)
    for project, values in sorted(box.entries.items()):
        for name, entry in sorted(values.items()):
            if plugin is None or plugin == name:
                print(f'Box: {name} / {scope(project)}: {entry.tier}; origin: {entry.origin}')
    for project in snapshot_projects(paths):
        try:
            _, consent = read_snapshot(paths, project)
        except SnapshotUnavailable as exc:
            print(f'WARNING: {exc}')
            continue
        for name, tier in sorted(consent.allow.items()):
            if plugin is None or name == plugin:
                print(f'Project: {name} / {scope(project)}: {tier}; origin: published project plugins: block')
        if consent.wildcard:
            print(f'Project: * / {scope(project)}: {consent.wildcard}; origin: published project plugins: block; '
                  'covers later-installed plugins')
    for project, values in sorted(flags.sensitive.items()):
        for name, reads in sorted(values.items()):
            if plugin is None or plugin == name:
                print(f'Root sensitive reads: {name} / {scope(project)}: {", ".join(sorted(reads))}; origin: root flag')
    for name in sorted(flags.security):
        if plugin is None or plugin == name:
            print(f'Root security flag: {name}: on; origin: root flag. {SECURITY_SCOPE}')
    for notice in migration_notices(paths):
        print(notice)
    print('Levels: observe reads app data; operate also runs app actions; manage also runs project platform actions. '
          'Box policy limits every level. Root project "*" accepts every level; manifest plugin "*" accepts observe only.')


def run(args, paths):
    if not args:
        usage_error('plugin', 'Choose plugin access show, list, add, remove, init, sensitive or security.')
    sub, tail = args[0], args[1:]
    if sub in {'show', 'list'}:
        parsed = parse_args('plugin', tail, max_positional=1)
        plugin = parsed.positional[0] if parsed.positional else None
        if plugin:
            validate_project_name(plugin)
        _show(paths, plugin)
        return
    if os.geteuid() != plugin_policy.OWNER:
        raise PermissionError('Plugin access changes need root. Run sudo boxmunge-server plugin access.')
    if sub == 'init':
        parse_args('plugin', tail)
        consequence = 'Create empty box consent if absent. Plugins receive no custom access from this file.'
        change = lambda: BoxConsent.create_empty(paths)
    elif sub in {'add', 'remove'}:
        parsed = parse_args('plugin', tail, min_positional=1, max_positional=1,
                            options={'--project', '--level'} if sub == 'add' else {'--project'})
        plugin, project = parsed.positional[0], parsed.get('--project')
        validate_project_name(plugin)
        if project is None:
            usage_error('plugin', 'plugin access needs --project NAME or "*".')
        check_project(project)
        if sub == 'add':
            level = parsed.get('--level')
            ConsentEntry(level, 'operator via plugin access')
            if plugin not in plugin_store.installed(paths):
                print(f'WARNING: {plugin} is not installed.')
            with read_only_registry():
                projects = load_registered_projects(paths)
            if project != '*' and project not in projects:
                print(f'WARNING: {project} is not a registered project.')
            consequence = f'Allow {plugin} to {level} on {project} within box policy. '
            consequence += {'observe': 'This permits app data reads.', 'operate': 'This also permits app actions.',
                            'manage': 'This also permits project platform actions with their session or passkey checks.'}[level]
            if project == '*':
                consequence += ' This covers every current and future project.'
            change = lambda: BoxConsent.add(paths, project, plugin, level, 'operator via plugin access')
        else:
            consequence = f'Remove box consent for {plugin} on {project}. Other project and root consent may still allow access.'
            change = lambda: BoxConsent.remove(paths, project, plugin)
    elif sub == 'sensitive':
        if not tail or tail[0] not in {'add', 'remove'}:
            usage_error('plugin', 'Choose plugin access sensitive add or remove.')
        action = tail[0]
        parsed = parse_args('plugin', tail[1:], min_positional=1, max_positional=1, options={'--read', '--project'})
        plugin, project, read = parsed.positional[0], parsed.get('--project'), parsed.get('--read')
        validate_project_name(plugin)
        validate_storage_project_name(project)
        if read not in {'logs', 'security'}:
            usage_error('plugin', 'Sensitive --read must be logs or security.')
        op = {'logs': 'project.logs', 'security': 'security.project'}[read]
        consequence = f'{"Allow" if action == "add" else "Revoke"} {plugin} sensitive {read} reads for {project}. Every use needs a passkey.'
        mutate = RootFlags.grant_sensitive if action == 'add' else RootFlags.revoke_sensitive
        change = lambda: mutate(paths, project, plugin, op)
    elif sub == 'security':
        parsed = parse_args('plugin', tail, min_positional=2, max_positional=2)
        plugin, state = parsed.positional
        validate_project_name(plugin)
        if state not in {'on', 'off'}:
            usage_error('plugin', 'plugin access security needs on or off.')
        consequence = f'Turn the security flag {state} for {plugin}. {SECURITY_SCOPE}'
        change = lambda: RootFlags.set_security(paths, plugin, state == 'on')
    else:
        usage_error('plugin', 'Choose plugin access show, list, add, remove, init, sensitive or security.')
    print(consequence)
    from boxmunge.commands.confirm import confirm
    if confirm('plugin access ' + sub, retry='run the same command in a terminal (ssh -t)'):
        change()
        print('Plugin access updated.')
