# SPDX-License-Identifier: Apache-2.0
"""The command that deploys a project's installed release again.

Remedies that say "deploy it again" must name a command prod-deploy
accepts from that state. A bare `prod-deploy <project>` is not one for a
bundle project whose inbox is empty (commands/deploy_no_bundle): it
needs --redeploy. A git project's bare prod-deploy deploys whatever its
ref names now, so the installed commit is named with --ref.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.state import StateError, read_state
from boxmunge.cmd_hint import cmd_hint

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def _is_git(paths: BoxPaths, project: str) -> bool:
    return (paths.project_dir(project) / "repo").exists()


def redeploy_command(paths: BoxPaths, project: str) -> str:
    """`prod-deploy ...` that deploys `project`'s installed release again."""
    if not _is_git(paths, project):
        return f"prod-deploy {project} --redeploy"
    installed = read_state(paths.project_deploy_state(project)).get("current_ref")
    if not isinstance(installed, str) or not installed:
        return f"prod-deploy {project}"  # never deployed: its ref is what there is
    return f"prod-deploy {project} --ref {installed}"


def redeploy_or_bare(paths: BoxPaths, project: str) -> str:
    """redeploy_command, for a message that must not fail on the deploy
    record: a git project whose record cannot be read gets its bare
    deploy, the newest commit on its ref (it has no inbox). Only a git
    project reads the record."""
    try:
        return redeploy_command(paths, project)
    except StateError:
        return f"prod-deploy {project}"


def deploy_ways(paths: BoxPaths, project: str) -> str:
    """Both deploys that start `project` from where it stands, quoted: its
    installed release again, or a new one (an upload's bundle, or the
    newest commit on a git project's ref)."""
    again = redeploy_command(paths, project)
    new = f"prod-deploy {project}"
    if again == new:
        return f"`{new}`"
    what = "for the newest commit on its ref" if _is_git(paths, project) else "after an upload"
    return f"`{again}`, or `{new}` {what}"


def deploy_from_pause(paths: BoxPaths, project: str) -> str:
    """The redeploy of a paused project, quoted: a deploy is refused while
    it is paused until `resume --no-start` hands the pause to it."""
    return (f"`{cmd_hint(f'resume {project} --no-start')}`, then "
            f"`boxmunge {redeploy_command(paths, project)}`")


def redeploy_either(project: str) -> str:
    """Both forms, for a message written where the project's kind is not
    known (no BoxPaths at hand)."""
    return (f"prod-deploy {project} --redeploy (a git project: prod-deploy {project} "
            f"--ref <its deployed commit>)")


def deploy_known_good(paths: BoxPaths, project: str) -> str:
    """The deploy of a release other than the installed one, quoted: an
    uploaded known-good bundle, or a git project's known-good commit."""
    if _is_git(paths, project):
        return f"`prod-deploy {project} --ref <a known-good commit>`"
    return f"upload a known-good bundle, then `prod-deploy {project}`"


NAME, ROLE, CHANGE = 'name', 'role', 'change'


class IdentityRefusal(ValueError):
    """A deploy-user bundle refused on identity. `kind` is NAME (it names a
    different plugin), ROLE, or CHANGE (host, source selector or path)."""

    def __init__(self, message, kind):
        super().__init__(message)
        self.kind = kind


def remove_then_install(name, source='<source>'):
    return f'sudo boxmunge-server plugin remove {name}; then sudo boxmunge-server plugin install --source {source}'


def identity_refusal_hint(entry, name, kind, request):
    """Root's next step after a deploy-user bundle is refused on identity.
    A role, host or source change is accepted by installing the reviewed
    bundle over the plugin; a name mismatch never echoes the bundle into a
    root command (it is unvetted code, and install cannot rename it)."""
    if kind in (ROLE, CHANGE):
        return ('After reviewing the bundle, root can accept the change with: '
                + plugin_install_command(entry, name, request))
    if kind == NAME:
        return (f"The bundle's manifest names a different plugin than the installed {name}. Fix the manifest "
                f"name, or remove {name} and install the bundle as its own plugin: "
                + remove_then_install(name, '<the source you intend to run (the refused bundle only after you have reviewed it)>'))
    return ('Nothing was changed: the installed plugin keeps running its recorded source, and the publisher must fix the bundle manifest. '
            f'If you need to reinstall it, root can reinstall the recorded source: {plugin_install_command(entry, name)}')


def plugin_install_command(entry, name, request=None):
    """The root install that restores a plugin when a deploy-user request is refused."""
    import shlex
    release = (entry or {}).get('release', {})
    if release.get('kind') != 'source':
        if isinstance(release.get('publisher'), dict) and release.get('image'):
            from boxmunge.plugin_registry_update import install_command
            return install_command(entry, name)  # reinstalls the recorded signed release
        return remove_then_install(name)
    source = release['source'] if len(release['commit_or_sha256']) == 40 else (request or {}).get(
        'bundle', release.get('selector', {}).get('bundle', release['source']))
    args = ['sudo', 'boxmunge-server', 'plugin', 'install', '--source', source]
    if len(release['commit_or_sha256']) == 40:
        args += ['--path', release['path']]
        ref = (request or {}).get('ref', release['ref'])
        if ref:
            args += ['--ref', ref]
    args += ['--host', entry['host']]
    return shlex.join(args)
