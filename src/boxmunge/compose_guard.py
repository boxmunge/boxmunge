# SPDX-License-Identifier: Apache-2.0
"""The only way boxmunge starts or recreates a project's containers.

Deploy validates a project's compose file, but root starts it again long
after: upgrades restart every project, container updates and CVE resumes
recreate them, `recover`, `resume`, `restore` and `stage` start them. The
files in the project directory may have changed by then, and Docker
follows symlinks in bind sources when it mounts them. So every start
first re-runs deploy's own validation (`validate_release_tree`) on the
files on disk and checks every bind source of the compose model it is
about to run (see boxmunge.bind_sources).

While an install transaction is open (.releases/install.json), a
production start is refused unless it is the core resuming that install:
the project directory may hold a half-installed release.

Staging runs from the slot (.releases/staged): its starts validate the
staged release there, resolve its model from it, and prove that model
mounts nothing of production's (I3, staging_isolation) before Compose
runs.

A start that fails a check does not happen: the refusal is logged, the
operator is alerted, and the running containers are left as they are.
ComposeRefused is a DockerError, so every caller already treats it as a
failed start.
"""
from __future__ import annotations

import functools
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING


from boxmunge import bind_sources, chown_hold, checked_start, compose_references
from boxmunge import compose_resolve, proxy_names
from boxmunge import docker_containers, host_config_alert, installed_config_alert, start_alerts
from boxmunge import compose_up_steps as up_steps
from boxmunge.bind_sources import BindSourceError
from boxmunge.checked_start import CheckedStart
from boxmunge.compose_own_files import BindProblems, container_bind_problems
from boxmunge.data_dirs import ReleaseStateError
from boxmunge.docker import compose_up, start_containers
from boxmunge.docker_run import DockerError
from boxmunge.git_target import GitTarget, recorded_target
from boxmunge.image_pins import pinned_image_problem
from boxmunge.intake import IntakeError, validate_release_tree
from boxmunge.log import log_error
from boxmunge.name_clash import ToldError, full, log_told, reworded, told
from boxmunge.notify import notify
from boxmunge.overlay_users import stale_containers_problem, stale_overlay_problem
from boxmunge.paths import RESERVED_PROJECT_NAMES
from boxmunge.pause import awaiting_deploy, is_paused
from boxmunge.redeploy_hint import deploy_from_pause, redeploy_command
from boxmunge.release_txn import load_txn, stale_reason, start_refusal
from boxmunge.staged_release import (
    STAGING_OVERLAY, SlotError, load_slot, slot_dir, staging_target,
)
from boxmunge.staging_copies import foreign_copies
from boxmunge.staging_isolation import separation_problems
from boxmunge.state import StateError
from boxmunge.supply_chain.start_check import digest_identity_problem

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


class ComposeRefused(DockerError):
    """A start refused because the project's files or mounts fail a check."""


class _Unstartable(ToldError):
    """The release as installed may not start: a name it would put on the
    shared proxy network, or (a `strict` start) anything an installed
    release is only alerted for."""


def _refused(paths: BoxPaths, project_name: str, component: str, reason: str,
             *, tampering: bool = True) -> ComposeRefused:
    message = reworded(lambda word: (
        f"Refused to start {project_name}: {word(reason).rstrip('.')}. Nothing was started "
        f"or recreated; its running containers were left as they are."))
    log_told(log_error, component, [message], paths, project_name)
    now, alerted_for = datetime.now(timezone.utc), full(reason)
    if not start_alerts.alerted_recently(paths, project_name, alerted_for, now):
        hint = (" If you did not make this change, a container may have tampered with "
                "the project's files: inspect it before redeploying." if tampering else "")
        # Only a delivered alert starts the quiet interval: one Pushover did
        # not take is tried again at the next refusal.
        if notify(paths, f"{project_name}: start refused", full(message) + hint,
                  component=component, project=project_name, priority=1):
            start_alerts.record_or_warn(paths, project_name, alerted_for, now, component)
    # Its callers print it and log it for the project, so it carries the general
    # text. The owner is told in full first: on stderr, because an MCP result
    # does not hold log lines, and as ERROR:, because a job's error keeps only those.
    if told(message) != str(message):
        print(f"ERROR: {told(message)}", file=sys.stderr)
    return ComposeRefused(str(message))


def _start_refusal(paths: BoxPaths, project_name: str, component: str, error: Exception,
                   redo: str) -> ComposeRefused:
    """A rule the release breaks as deployed (_Unstartable, a StandingRefusal)
    is fixed in compose.yml and redeployed; anything else may be a change to
    the project's files since the deploy."""
    if isinstance(error, _Unstartable) or (isinstance(error, IntakeError) and error.standing):
        reason = reworded(lambda word: f"{word(error.problem)} Fix compose.yml, then {redo}")
        return _refused(paths, project_name, component, reason, tampering=False)
    return _refused(paths, project_name, component,
                    error.problem if isinstance(error, IntakeError) else str(error))


def _refuse_if_install_open(paths: BoxPaths, project_name: str, component: str,
                            txn: str | None) -> None:
    """Production starts wait for an open install: only the core resuming it
    (which passes its id) may start production. The reason names the
    install's ref and phase, so the alert repeats once per transaction and
    then every _ALERT_INTERVAL."""
    try:
        open_txn = load_txn(paths, project_name)
    except ReleaseStateError as e:
        raise _refused(paths, project_name, component, str(e), tampering=False) from e
    if open_txn is None or open_txn.id == txn:
        return
    reason = start_refusal(paths, project_name, open_txn, stale_reason(paths, project_name, open_txn))
    raise _refused(paths, project_name, component, reason, tampering=False)


def _refuse_stale_overlay(paths: BoxPaths, project_name: str, component: str,
                          compose_files: list[str], deploying: bool, txn: str | None) -> None:
    """A start that runs the overlay as it is, after the users record
    changed, would run a service as its old user (overlay_users). Deploys
    and the cores resuming an install write the overlay themselves."""
    if deploying or txn is not None:
        return
    if paths.project_compose_override(project_name).name not in compose_files:
        return
    problem = stale_overlay_problem(paths, project_name)
    if problem is not None:
        raise _refused(paths, project_name, component, problem, tampering=False)


def _check_staging(paths: BoxPaths, project_name: str, *, component: str,
                   record: bool) -> CheckedStart:
    """Staging runs from the slot: validate the staged release there,
    resolve the model from it, prove I3 on that model, and check (or record)
    its bind sources against the project dir as staging's own record, whose
    control files are the slot's (a production deploy during the stage
    changes none of them)."""
    project_dir = paths.project_dir(project_name)
    try:
        meta = load_slot(paths, project_name)
    except SlotError as e:
        raise _refused(paths, project_name, component, f"its staged slot is unusable: {e}; "
                       f"unstage {project_name}, or stage again") from e
    if meta is None:
        raise _refused(paths, project_name, component,
                       f"nothing is staged for {project_name}", tampering=False)
    target = staging_target(paths, project_name)
    release = target.cwd
    try:
        manifest = validate_release_tree(release, project_name, paths, component,
                                         staging=True)
        _, read_files = compose_references.walk_references(release / "compose.yml", (release,))
        read_files = [*read_files, *(Path(f) for f in target.files)]
        model = compose_resolve.resolve_deployed_config(
            target.cwd, target.files, target.project_name, all_profiles=True,
            project_directory=target.project_directory, env_file=target.env_file)
        read_files += compose_resolve.model_env_files(model, target.project_directory or release)
        problems = separation_problems(model, project_dir, release,
                                       foreign_copies(project_dir, meta.made))
        problems += proxy_names.merged_problems(
            model, proxy_names.holder(project_name, manifest, staging=True))
        if problems:
            raise BindSourceError(problems[0])
        sources = bind_sources.model_sources(model, project_dir)
        record_path = paths.project_bind_record(project_name, staging=True)
        if record:
            control = bind_sources.control_hashes(project_dir, read_files, control_root=release)
            kinds = bind_sources.record(project_dir, sources, control, record_path)
        else:
            rec = bind_sources.read_record(record_path, redo=f"stage {project_name} again")
            kinds = rec["sources"]
            bind_sources.check_sources(project_dir, sources, kinds)
            control = bind_sources.check_control(
                project_dir, read_files, rec["control"], control_root=release,
                redo=f"stage {project_name} again")
    except (IntakeError, compose_resolve.ComposeResolveError, BindSourceError, OSError,
            ReleaseStateError) as e:
        raise _start_refusal(paths, project_name, component, e,
                             f"stage {project_name} again") from e
    return checked_start.issue(project_name, target.files, model, sources, kinds, read_files,
                               control, walked=(), control_root=release)


def check_start(
    paths: BoxPaths, project_name: str, *, component: str,
    compose_files: list[str] | None = None, staging: bool = False, record: bool = False,
    deploying: bool = False, txn: str | None = None, regenerated: bool = False,
    earlier: CheckedStart | None = None, strict: bool = False,
) -> CheckedStart:
    """Re-validate the project and check every bind source it would mount.
    Returns what it checked: the resolved model the start runs.

    The model it resolves (compose.yml with the overlay) may put nothing on
    boxmunge-proxy but the overlay's routed services and aliases
    (proxy_names.merged_problems): refused at every start. What an installed
    release is only alerted for (installed_config_alert) is refused too by a
    `strict` start: a deploy's or promote's start of the release it installs.

    `earlier` is what this operation's own check of the same production
    start returned (resume and restore check before they touch a
    container). The refusals that read the box's state and its containers
    run again; while every file and bind source is as that check read it
    (checked_start.unchanged), its validation and its model stand, and
    `earlier` is returned. Anything else is checked in full.

    A `staging` start is checked against the slot (_check_staging), with
    staging's compose files; `compose_files` and `txn` are production's and
    mean nothing there. A production start needs `compose_files`.

    A production start while an install transaction is open is refused
    unless `txn` is that transaction's id (the core resuming it).

    `record` (deploy, stage, upgrade) records the sources' kinds and the
    sha256 of every file boxmunge reads (those the reference walk found and
    the env files of the resolved model), instead of comparing them with the
    record; missing sources are created first. Deploy, stage and rollback
    record a release they have just installed and validated. `regenerated`
    (the upgrade, the user-namespace switch) renews the record in place,
    from configs boxmunge regenerated: every control file it did not write
    must still match the record first (bind_sources.check_kept_control), so
    only a redeploy re-blesses a file a container rewrote.

    Unless `deploying`, the project's EXISTING containers' bind mounts are
    inspected too (stale_containers): a project deployed before these rules
    whose container already mounts the project directory, or a control
    file, read-write is refused — a plain restart would just re-run the
    compromised mount. `deploying` callers replace every container from the
    checked files (deploy, promote and stage install a freshly validated
    release; resume recreates what stale_containers names) or start none
    (the upgrade's record of a paused or quarantined project, whose own
    start checks them).

    Raises ComposeRefused.
    """
    host_config_alert.report_at_start(paths, component)
    if staging:
        if compose_files is not None or txn is not None or earlier is not None:
            raise ValueError("a staging start runs the slot's own files and no install "
                             "transaction; pass none of compose_files, txn and earlier")
        return _check_staging(paths, project_name, component=component, record=record)
    if compose_files is None:
        raise ValueError("a production start check needs compose_files")
    if regenerated and not record:
        raise ValueError("`regenerated` renews a record: pass record=True with it")
    if earlier is not None and record:
        raise ValueError("a start on an earlier check records nothing: pass one or the other")
    if strict and not record:
        raise ValueError("a `strict` start installs a release, which it records: pass "
                         "record=True with it")
    project_dir = paths.project_dir(project_name)
    record_path = paths.project_bind_record(project_name)
    _refuse_if_install_open(paths, project_name, component, txn)
    _refuse_stale_overlay(paths, project_name, component, compose_files, deploying, txn)
    if earlier is not None:
        # The containers first, against the files the check walked: what it
        # read is compared last, as in the full check, which also words the
        # refusal of anything changed.
        earlier = checked_start.of_start(earlier, project_name, compose_files)
        held = [] if deploying else _container_problems(
            paths, project_name, component, project_dir, list(earlier.walked)).refused
        if checked_start.unchanged(earlier, project_name, project_dir, compose_files):
            if held:
                raise _refused(paths, project_name, component, held[0] + _REDEPLOY)
            installed_config_alert.report(paths, project_name, component,
                                          list(earlier.tolerated))
            return earlier
    tolerated: list[str] = []
    try:
        manifest = validate_release_tree(project_dir, project_name, paths, component,
                                         lenient_values=True, tolerated=tolerated)
        _, walked = compose_references.walk_references(
            project_dir / compose_files[0], (project_dir,))
        if not deploying:
            problems = _container_problems(paths, project_name, component, project_dir,
                                           walked)
            if problems.refused:
                raise BindSourceError(problems.refused[0] + _REDEPLOY)
        model = compose_resolve.resolve_deployed_config(
            project_dir, compose_files, project_name, all_profiles=True)
        # Shared-network names are never tolerated. Capability opt-ins on an
        # installed release use the existing ERROR-and-alert grace path.
        refusals = proxy_names.merged_problems(
            model, proxy_names.holder(project_name, manifest, staging=False),
            tolerated=tolerated)
        if refusals or (strict and tolerated):
            raise _Unstartable((refusals or tolerated)[0])
        read_files = [*walked, *compose_resolve.model_env_files(model, project_dir)]
        from boxmunge.admin_overlay import checked_model
        sources = bind_sources.model_sources(checked_model(paths, manifest, model), project_dir)
        if record:
            control = (bind_sources.check_kept_control(
                project_dir, read_files, record_path, redo=_renewal_redo(paths, project_name))
                if regenerated else bind_sources.control_hashes(project_dir, read_files))
            kinds = bind_sources.record(project_dir, sources, control, record_path)
        else:
            rec = bind_sources.read_record(record_path,
                                           redo=redeploy_command(paths, project_name))
            kinds = rec["sources"]
            bind_sources.check_sources(project_dir, sources, kinds)
            control = bind_sources.check_control(project_dir, read_files, rec["control"],
                                                 redo=redeploy_command(paths, project_name))
    except (_Unstartable, IntakeError, compose_resolve.ComposeResolveError, BindSourceError,
            OSError) as e:
        raise _start_refusal(paths, project_name, component, e,
                             redeploy_command(paths, project_name)) from e
    # The model's problems name every mount the containers would hold.
    installed_config_alert.report(paths, project_name, component, tolerated)
    return checked_start.issue(project_name, compose_files, model, sources, kinds, read_files,
                               control, walked=walked, tolerated=tolerated)


def check_kept_files(paths: BoxPaths, project_name: str, *, component: str) -> None:
    """Before an upgrade (or the user-namespace switch) regenerates anything
    from a project's files (its Caddy site, overlay, maintenance page): the
    control files it reads still hash to the record, so a file changed since
    the deploy changes nothing live (bind_sources.check_kept_control). The
    renewal itself checks again (check_start's `regenerated`). Raises
    ComposeRefused."""
    project_dir = paths.project_dir(project_name)
    compose = project_dir / "compose.yml"
    try:
        # No compose.yml names no further files; its own absence is a
        # mismatch against a recorded hash, and the validator refuses it.
        read_files = (compose_references.walk_references(compose, (project_dir,))[1]
                      if os.path.lexists(compose) else [])
        bind_sources.check_kept_control(project_dir, read_files,
                                        paths.project_bind_record(project_name),
                                        redo=_renewal_redo(paths, project_name))
    except (BindSourceError, OSError) as e:
        raise _refused(paths, project_name, component, str(e)) from e


def _renewal_redo(paths: BoxPaths, project_name: str) -> str:
    """The redeploy a renewal's refusal names: a paused project's deploy is
    refused until `resume --no-start` hands the pause to it."""
    if is_paused(project_name, paths) and not awaiting_deploy(project_name, paths):
        return deploy_from_pause(paths, project_name)
    return redeploy_command(paths, project_name)


# A container_bind_problems refusal: the containers must be replaced, which a
# deploy does (resume does it itself: stale_containers).
_REDEPLOY = " The project's containers hold this mount; redeploy to replace it."


def _git_target(paths: BoxPaths, project_name: str, component: str) -> GitTarget:
    """The project's recorded git target (git_target.recorded_target);
    ComposeRefused when its deploy record holds no valid one."""
    try:
        return recorded_target(paths, project_name)
    except StateError as e:
        raise _refused(paths, project_name, component, str(e), tampering=False) from e


def _container_problems(paths: BoxPaths, project_name: str, component: str,
                        project_dir: Path, read_files: list[Path]) -> BindProblems:
    existing = docker_containers.container_bind_sources(project_name)
    return container_bind_problems(existing, project_dir, read_files,
                                   target=_git_target(paths, project_name, component))


def stale_containers(paths: BoxPaths, project_name: str, *, component: str,
                     compose_files: list[str]) -> str | None:
    """Why the project's existing containers must be recreated rather than
    started again (a mount the own-file rules refuse, made before them), or
    None. The files are checked by check_start either way; a start that
    recreates passes `deploying` and `force_recreate`. Raises ComposeRefused
    when the compose files cannot be read, DockerError when Docker cannot
    be asked."""
    project_dir = paths.project_dir(project_name)
    try:
        _, read_files = compose_references.walk_references(
            project_dir / compose_files[0], (project_dir,))
    except (compose_resolve.ComposeResolveError, OSError) as e:
        raise _refused(paths, project_name, component, str(e)) from e
    problems = _container_problems(paths, project_name, component, project_dir,
                                   read_files).refused
    return problems[0] if problems else None


def compose_up_checked(
    paths: BoxPaths, project_name: str, *, component: str,
    compose_files: list[str] | None = None, staging: bool = False, record: bool = False,
    deploying: bool = False, switching: bool = False,
    force_recreate: bool = False, services: list[str] | None = None, start: bool = True,
    txn: str | None = None, regenerated: bool = False,
    earlier: CheckedStart | None = None, strict: bool = False,
) -> None:
    """check_start, then `docker compose up` of the model it resolved
    (`start=False`: create without starting, which still mounts nothing yet
    but fixes every bind source in the containers it creates). Staging runs
    from the slot, with its own files. A production up of every service clears the slot's
    production_stopped marker and sweeps 0.10.1's live-scripts copy.

    No start pulls or builds (`--pull never --no-build`, whatever a
    service's `pull_policy` says): it runs only the local images a deploy
    (or stage) built, pulled and decided users for, or that container-update
    pulled and checked. The image a build service's container runs gets
    back a platform name it lost first (compose_up_steps). A start
    whose image is missing is refused, naming it, and so is a production
    start whose pinned image is not the one its pin records
    (image_pins.pinned_image_problem), or that does not run an approved
    service at its approved digest
    (supply_chain.start_check.digest_identity_problem). Both checks hold
    every production start but a release switch: `switching` (a deploy's
    start of the release it installs) or an install transaction (`txn`).
    `deploying` (recreate every container, as resume does for stale ones)
    is not a switch. A running container whose
    image the local image store no longer has is recreated
    (compose_up_steps). `strict`: see check_start. Raises ComposeRefused,
    compose_up_steps.ComposeUpFailed once the up has run, or DockerError before it."""
    checked = check_start(paths, project_name, component=component,
                          compose_files=compose_files, staging=staging, record=record,
                          deploying=deploying, txn=txn, regenerated=regenerated,
                          earlier=earlier, strict=strict)
    if staging:
        target = staging_target(paths, project_name)
        where = {"project_dir": target.cwd, "project_directory": target.project_directory,
                 "env_file": target.env_file}
        files, compose_project = list(target.files), target.project_name
        overlay = slot_dir(paths, project_name) / STAGING_OVERLAY
    else:
        where = {"project_dir": paths.project_dir(project_name)}
        files, compose_project = list(compose_files or []), project_name
        overlay = paths.project_compose_override(project_name)
        if overlay.name not in files:
            overlay = None
    run_dir = where.pop("project_dir")
    up = functools.partial(compose_up, run_dir, compose_files=files, build=False,
                           project_name=compose_project, start=start, pinned=True, **where)
    up_steps.restore_build_names(paths, project_name, compose_project, overlay, component)
    redo = f"stage {project_name}" if staging else redeploy_command(paths, project_name)
    images = up_steps.start_images(checked.model, compose_project, services)
    # Before the up: Compose creates in dependency order and fails only at
    # the service whose image is missing, after those ahead of it.
    missing = docker_containers.absent_images(images)
    if missing:
        raise _refused(paths, project_name, component, up_steps.missing_text(missing)
                       + f": a start runs only images a deploy built or pulled; run {redo}",
                       tampering=False)
    if not staging:
        switch = switching or txn is not None
        for check in (pinned_image_problem, digest_identity_problem):
            problem = check(paths, project_name, overlay, images, switching=switch)
            if problem is not None:
                raise _refused(paths, project_name, component, problem, tampering=False)
    try:
        up(force_recreate=force_recreate, services=services)
    except DockerError as e:
        raise up_steps.up_failed(e, images, redo) from e
    try:
        up_steps.recreate_without_image(paths, project_name, compose_project, component,
                                        services, up)
    except DockerError as e:
        raise up_steps.ComposeUpFailed(str(e)) from e
    if not staging and start:
        # `services` brings up those they depend on too (start_images).
        chown_hold.after_start(paths, project_name,
                               None if services is None else sorted(images), component)
    # A partial up (restore's one service) may leave the rest stopped.
    if not staging and start and not services:
        up_steps.clear_copy_stop(paths, project_name, component)
        up_steps.sweep_live_scripts(paths, project_name, component)


def check_containers_start(paths: BoxPaths, project_name: str, names: list[str], *,
                           component: str) -> None:
    """Check what starting production's existing, stopped containers would
    mount. A `docker start` reads no compose file — it mounts what each
    container was created with — so only the containers' own bind mounts
    are checked: the own-file and nesting rules, and each source walked
    without following links, of the kind recorded at deploy. The containers
    to start (`names`) must run as the users record says. Raises
    ComposeRefused, also while an install transaction is open (no install
    resumes by restarting stopped containers), as check_start does."""
    host_config_alert.report_at_start(paths, component)
    _refuse_if_install_open(paths, project_name, component, None)
    project_dir = paths.project_dir(project_name)
    try:
        existing = docker_containers.container_bind_sources(project_name)
        problems = container_bind_problems(existing, project_dir, [],
                                           target=_git_target(paths, project_name, component))
        if problems.refused:
            raise BindSourceError(problems.refused[0] + _REDEPLOY)
        # Logged, not alerted: the start check that made these containers
        # alerted the episode, naming the compose file's every problem.
        for problem in problems.tolerated:
            log_error(component, f"{project_name} starts containers 0.12 refuses at the "
                      f"next deploy: {problem}", paths, project=project_name)
        from boxmunge.admin_overlay import existing_sources
        if existing:
            existing = existing_sources(paths, project_name, existing)
        sources = {bind_sources.project_rel(src, project_dir) for src, _rw in existing}
        rec = bind_sources.read_record(paths.project_bind_record(project_name),
                                       redo=redeploy_command(paths, project_name))
        bind_sources.check_sources(project_dir, sources, rec["sources"])
    except (BindSourceError, OSError) as e:
        raise _refused(paths, project_name, component, str(e)) from e
    if os.path.lexists(paths.project_users_record(project_name)):
        starting = {c.service for c in docker_containers.project_containers(project_name)
                    if c.name in names}
        created = {svc: user for svc, user in
                   docker_containers.container_users(project_name).items() if svc in starting}
        stale = stale_containers_problem(paths, project_name, created)
        if stale is not None:
            raise _refused(paths, project_name, component, stale, tampering=False)


def start_containers_checked(
    paths: BoxPaths, project_name: str, names: list[str], *, component: str,
) -> None:
    """check_containers_start, then `docker start` the named containers.
    Raises ComposeRefused or DockerError."""
    check_containers_start(paths, project_name, names, component=component)
    start_containers(names)


def create_plugin_retention_checked(plugin: str, image: str, *, runner=None) -> None:
    """Retain a local plugin image in a stopped, isolated container.

    The template has no host paths or caller-supplied container options.
    It never starts the image and cannot adopt an ordinary project's name.
    """
    from boxmunge.docker import create_image_retention
    from boxmunge.platform_names import plugin_retention_name
    create_image_retention(plugin_retention_name(plugin, image), image, runner=runner)


def compose_up_platform(stack_dir: Path, compose_files: list[str], stack: str, *,
                        build: bool) -> None:
    """`docker compose up` for one of the platform's own stacks (Caddy).

    Their compose files are boxmunge's, outside every project directory,
    and they mount no project's files, so there is no project to check.
    """
    if stack not in RESERVED_PROJECT_NAMES:
        raise ValueError(f"{stack!r} is not a platform stack; start projects with "
                         f"compose_up_checked")
    compose_up(stack_dir, compose_files=compose_files, build=build, project_name=stack)


def compose_up_canary(paths: BoxPaths, project_name: str, *, compose_files: list[str],
                      force_recreate: bool = False,
                      services: list[str] | None = None) -> None:
    """`docker compose up` for the self-test canary, without the project checks.

    The canary is boxmunge's own fixture, copied fresh from the installed
    release by `self-test` and torn down after it. It publishes a host
    port, which no project may, so it cannot pass them. Only `restore`
    called by `self-test` uses this. Like every start, it neither pulls nor
    builds: `self-test` built and pulled the canary's images when it
    brought it up.
    """
    compose_up(paths.project_dir(project_name), compose_files=compose_files, build=False,
               project_name=project_name, force_recreate=force_recreate, services=services,
               pinned=True)


def compose_up_rehearsal(run_dir: Path, project_name: str, *, compose_file: str,
                         start: bool = True, force_recreate: bool = False,
                         services: list[str] | None = None) -> None:
    """`docker compose up` for a rehearsal's own copy, without the project checks.

    The file is boxmunge's, written from the model production runs with and
    proven to share nothing with it (recovery.isolate.prove) before the first
    call. Only a rehearsal uses this. It neither pulls nor builds: it runs
    the images production runs.
    """
    compose_up(run_dir, compose_files=[compose_file], build=False, project_name=project_name,
               start=start, force_recreate=force_recreate, services=services, pinned=True)
