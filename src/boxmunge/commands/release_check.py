# SPDX-License-Identifier: Apache-2.0
"""The release check for a project key's stage, promote, prod-deploy and
rollback.

A project key releases new code under the policy the box's owner installed.
prepare() refuses a flag the key's preset does not allow (access/presets),
then looks at the release the command would act on and refuses one that
has a host pre_deploy hook, changes the project's policy (the comparison the
action API makes, api/release_plans) or belongs to another project. What
passed is pinned (boxmunge.release_pin), and the core refuses anything else.
The core's own checks, cooldown and image approvals all still run.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from boxmunge import release_pin
from boxmunge.access.presets import PRESETS
from boxmunge.api import release_plans
from boxmunge.api.plans import state_token
from boxmunge.api.policy import differences
from boxmunge.fileutil import project_lock
from boxmunge.fs_tree import mkdir_nofollow
from boxmunge.git_slot import fetch, materialise, resolve_ref
from boxmunge.git_target import recorded_target, require_target_files
from boxmunge.intake import extract_candidate, incoming_workspace
from boxmunge.log import log_error
from boxmunge.manifest import load_manifest
from boxmunge.release_pin import ENV_VAR, ReleasePin, tree_fingerprint
from boxmunge.release_txn import load_txn
from boxmunge.source import bundle_ref, resolve_bundle_source
from boxmunge.staged_release import load_slot, release_dir, slot_dir
from boxmunge.staging_copies import slot_made
from boxmunge.state import read_state

if TYPE_CHECKING:
    from boxmunge.access.schema import PresetGrant
    from boxmunge.paths import BoxPaths

MAX_NAMED = 20


class ApiPrincipal(Protocol):
    @property
    def id(self) -> str: ...


class Principal(Protocol):
    @property
    def is_owner(self) -> bool: ...

    def principal_for_api(self) -> ApiPrincipal: ...

    def grant_for(self, project: str) -> PresetGrant | None: ...


@dataclass(frozen=True)
class Prepared:
    """`refusal`: print it and do not run the core. Otherwise add `env` to
    the core's environment, or call the core in this process inside
    `applied()`. Both are empty for an owner."""
    refusal: str | None = None
    env: Mapping[str, str] = field(default_factory=dict)
    pin: ReleasePin | None = None

    def applied(self) -> AbstractContextManager[None]:
        if self.refusal is not None:
            raise RuntimeError(f"a refused release must not run: {self.refusal}")
        return nullcontext() if self.pin is None else release_pin.applied(self.pin)


class _Refused(Exception):
    """The release is not one a project key may run."""


def prepare(paths: BoxPaths, form: str, project: str, args: list[str],
            principal: Principal) -> Prepared:
    """Check the release `form` (stage, promote, prod-deploy or rollback)
    would act on. `args` are the command's own arguments, with or without
    the project's name. Takes the project lock for the check and releases
    it. Never raises: whatever goes wrong in the check is a refusal."""
    try:
        if principal.is_owner:
            return Prepared()
        check = _CHECKS.get(form)
        if check is None:
            raise _Refused(f"'{form}' has no release check.")
        requester = principal.principal_for_api().id
        if not requester:
            raise _Refused("This session has no principal id to record the release under.")
        flags, ref = _read(args, project)
        _allowed(principal.grant_for(project), form, project, flags)
        with project_lock(project, paths):
            pin = check(paths, project, flags, ref, requester)
    except _Refused as e:
        return _refusal(paths, form, project, str(e))
    except (Exception, SystemExit) as e:  # noqa: BLE001 - an unchecked release must not run
        return _refusal(paths, form, project,
                        f"The release could not be checked ({type(e).__name__}: {e}).")
    return Prepared(env={ENV_VAR: pin.to_json()}, pin=pin)


def _refusal(paths: BoxPaths, form: str, project: str, reason: str) -> Prepared:
    log_error(form, f"Release check refused: {reason}", paths, project=project)
    return Prepared(refusal=f"ERROR: {form} {project} refused: {reason} Nothing was changed.")


def _ssh_review(what: str) -> _Refused:
    return _Refused(f"{what} and needs an SSH review: ask the box's owner to run this "
                    f"command.")


def _read(args: list[str], project: str) -> tuple[frozenset[str], str | None]:
    """(every flag and option given, --ref's value). The core parses the
    arguments in full, by the same rules (commands/argv): exact names only,
    so `--ref=x` or a shortened name is an unknown flag here and there."""
    flags, options, rest = set(), {}, iter(args)
    for arg in rest:
        if arg in ("--ref", "--reason"):
            value = next(rest, None)
            if value is None or arg in options:
                raise _Refused(f"{arg} needs one value, once.")
            options[arg] = value
            flags.add(arg)
        elif arg.startswith("-"):
            flags.add(arg)
        elif arg != project:
            raise _Refused(f"'{arg}' is not this session's project '{project}'.")
    return frozenset(flags), options.get("--ref")


def _allowed(grant: PresetGrant | None, form: str, project: str,
             flags: frozenset[str]) -> None:
    preset = None if grant is None else PRESETS[grant.preset]
    if preset is None or not preset.allows_command(form):
        raise _ssh_review(f"This session's key may not run '{form}' for '{project}'")
    closed = sorted(flag for flag in flags
                    if not preset.allows_command(form, frozenset({flag})))
    if closed:
        raise _ssh_review(f"'{form}' with {', '.join(closed)} is not open to project keys")


def _no_open_install(paths: BoxPaths, project: str) -> None:
    if load_txn(paths, project) is not None:
        raise _ssh_review(f"An install of '{project}' is still open")


def _installed_manifest(paths: BoxPaths, project: str) -> dict[str, Any]:
    path = paths.project_manifest(project)
    if not path.exists():
        raise _ssh_review(f"'{project}' has no installed release yet; its first one sets "
                          f"its policy")
    return load_manifest(path)


def _no_hook(manifest: dict[str, Any], whose: str) -> None:
    if manifest.get("deploy", {}).get("pre_deploy"):
        raise _ssh_review(f"{whose} has a host pre_deploy hook")


def _within_policy(paths: BoxPaths, project: str, tree: Path) -> None:
    """Refuse a release that is another project's, has a hook, or changes
    anything the installed release's policy governs."""
    installed = _installed_manifest(paths, project)
    manifest = load_manifest(tree / "manifest.yml")
    recorded = read_state(paths.project_deploy_state(project)).get("project_id", "")
    own, found = installed.get("id", ""), manifest.get("id", "")
    if found != own or (recorded and found != recorded):
        raise _ssh_review(f"The release's manifest id ({found or 'none'}) is not "
                          f"'{project}''s ({recorded or own or 'none'})")
    _no_hook(manifest, "The release")
    _no_hook(installed, "The installed release")
    changed = differences(
        release_plans.policy(paths.project_dir(project), project, installed),
        release_plans.policy(tree, project, manifest))
    if changed:
        more = f" and {len(changed) - MAX_NAMED} more" if len(changed) > MAX_NAMED else ""
        raise _ssh_review(f"The release changes the project's policy "
                          f"({', '.join(changed[:MAX_NAMED])}{more})")


def _new_release(form: str) -> Callable[..., ReleasePin]:
    """stage or prod-deploy: a commit, or a bundle from the inbox."""
    def check(paths: BoxPaths, project: str, flags: frozenset[str],
              ref: str | None, requester: str) -> ReleasePin:
        _no_open_install(paths, project)
        state = state_token({"project": project}, paths)
        if "--redeploy" in flags:
            _no_hook(_installed_manifest(paths, project), "The installed release")
            return ReleasePin(form, project, "installed", "installed", state, requester)
        installed = _installed_manifest(paths, project)
        repo = paths.project_dir(project) / "repo"
        if repo.exists():       # the cores' own test for a git project
            wanted = ref or installed.get("ref", "main")
            fetch(repo)
            sha = resolve_ref(repo, wanted)
            _check_commit(paths, project, sha, wanted)
            return ReleasePin(form, project, "git", sha, state, requester)
        bundle_path = resolve_bundle_source(project, paths, ref=ref)
        with (release_pin.private_copy(bundle_path) as (copy, sha256),
              incoming_workspace(paths, project) as workspace):
            _within_policy(paths, project, extract_candidate(copy, workspace))
        return ReleasePin(form, project, "bundle", bundle_ref(bundle_path), state, requester,
                          bundle_sha256=sha256)
    return check


def _check_commit(paths: BoxPaths, project: str, sha: str, wanted: str) -> None:
    """Check one commit of production's repository, in a clone of its own."""
    project_dir, target = paths.project_dir(project), recorded_target(paths, project)
    require_target_files(project_dir / "repo", sha, target, wanted)
    with incoming_workspace(paths, project) as workspace:
        tree = workspace / "release"
        mkdir_nofollow(tree)
        materialise(project_dir, sha, tree, target=target, made=slot_made(paths, project))
        _within_policy(paths, project, tree)


def _promote(paths: BoxPaths, project: str, flags: frozenset[str],
             ref: str | None, requester: str) -> ReleasePin:
    _no_open_install(paths, project)
    state = state_token({"project": project}, paths)
    meta = load_slot(paths, project)
    if meta is None:
        raise _Refused(f"Nothing is staged. Run: stage {project}.")
    if meta.state != "ready":
        raise _Refused(f"The staged release is '{meta.state}', not ready. Run 'stage "
                       f"{project}' again, or 'unstage {project}'.")
    if meta.kind == "git":
        # promote installs the commit, not the slot's files.
        _check_commit(paths, project, meta.ref, meta.ref)
        return ReleasePin("promote", project, "staged", meta.ref, state, requester,
                          slot=meta.id)
    tree = release_dir(slot_dir(paths, project))
    code = tree_fingerprint(tree)
    _within_policy(paths, project, tree)
    return ReleasePin("promote", project, "staged", meta.ref, state, requester,
                      slot=meta.id, code=code)


def _rollback(paths: BoxPaths, project: str, flags: frozenset[str],
              ref: str | None, requester: str) -> ReleasePin:
    from boxmunge.commands.rollback import checked_target, find_rollback_target
    _no_open_install(paths, project)
    state = state_token({"project": project}, paths)
    target = checked_target(paths, project, find_rollback_target(paths, project), None,
                            whole=False)
    if target.tree is None:
        raise _ssh_review("Rolling back a git project has no separate release to check")
    code = tree_fingerprint(target.tree)
    _within_policy(paths, project, target.tree)
    return ReleasePin("rollback", project, "previous", target.ref, state, requester,
                      code=code, snapshot=target.snapshot)


_CHECKS: dict[str, Callable[..., ReleasePin]] = {
    "stage": _new_release("stage"),
    "prod-deploy": _new_release("prod-deploy"),
    "promote": _promote,
    "rollback": _rollback,
}
