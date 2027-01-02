# SPDX-License-Identifier: Apache-2.0
"""boxmunge project-delete <project> — destructive removal: containers, files, registry.

Containers (production and staging) are torn down first. If that fails,
nothing is deleted: the compose files are what a retry needs to reach the
containers. ``--force`` deletes anyway and warns that containers may be
left running. On success every per-project file goes, including pause and
quarantine markers, so a project later created with the same name starts
clean. The project directory goes before that state, and the registry entry
last: a delete that stops part-way leaves the project registered with its
pause, quarantine and supply-chain pins still in force.
"""

import os
import pwd
import sys
from pathlib import Path

from boxmunge.plugin_consent_snapshot import remove as end_project_access
from boxmunge import consent_snapshot_client
from boxmunge.bind_sources import BindSourceError
from boxmunge.fs_tree import rmdir_nofollow, rmtree_nofollow
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.commands.confirm import confirm
from boxmunge.built_images import remove_built_images
from boxmunge import docker_containers
from boxmunge.data_helper import container_owned_dirs, empty_under
from boxmunge.deploy_dirs import fix_command
from boxmunge.docker import DockerError, caddy_reload
from boxmunge.compose_stop import compose_down
from boxmunge.fileutil import LockError, project_lock
from boxmunge.lifecycle import migration_refusal
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.paths import BoxPaths
from boxmunge.offsite_deleted import deletion_record, record_deleted
from boxmunge.project_alerts import ALERT_KINDS, alert_state
from boxmunge.project_registry import is_registered, remove_project as registry_remove
from boxmunge.staged_release import has_slot, refuse_planted, staging_target
from boxmunge.start_alerts import record_path
from boxmunge.supply_chain.forget import forget_supply_chain, supply_chain_files


def project_state_files(paths: BoxPaths, name: str) -> list[Path]:
    """Every per-project file kept outside the project directory.

    The project lock file (``state/<name>.lock``) is deliberately absent:
    project-delete holds that lock, and unlinking a lock file in use would
    let a new opener lock a fresh inode alongside the current holder.
    """
    return [
        paths.project_health_state(name),
        paths.project_deploy_state(name),
        paths.project_bind_record(name),
        paths.project_bind_record(name, staging=True),
        paths.project_users_record(name),
        paths.project_users_record(name, staging=True),
        paths.project_user_drift(name),
        paths.project_paused_state(name),
        paths.project_quarantine_state(name),
        paths.project_scan_state(name),
        paths.project_fix_grace(name),
        paths.project_image_pins(name),
        paths.project_autofix_records(name),
        paths.project_autofix_marker(name),
        paths.project_autofix_queue(name),
        paths.project_autofix_journal(name),
        paths.project_autofix_failed(name),
        record_path(paths, name),
        paths.project_backup_state(name),
        paths.project_recovery_state(name),
        paths.container_update_target_state(name),
        *(alert_state(paths, name, kind) for kind in ALERT_KINDS),
    ]


def remove_project_state(paths: BoxPaths, name: str) -> None:
    """Delete the per-project files kept outside the project directory,
    the supply-chain ones under their own locks (supply_chain.forget).
    Caller holds the project lock."""
    for state_file in project_state_files(paths, name):
        unlink_nofollow(state_file, missing_ok=True)
    forget_supply_chain(paths, name)
    try:   # fails loudly on a record kind ALERT_KINDS lacks
        rmdir_nofollow(paths.project_alerts_dir(name))
    except FileNotFoundError:
        pass


def unremovable_files(paths: BoxPaths, name: str) -> list[str]:
    """What project-delete would fail to remove outside the project directory,
    as this user: each file (and the alerts directory) whose directory it
    cannot write, with the supervisor's fix. Asked before anything changes,
    so a delete never stops half-way on one (a root-made directory, such as
    the state/container-updates of 0.11's root timer)."""
    removed = [*project_state_files(paths, name), *supply_chain_files(paths, name),
               paths.project_caddy_site(name), paths.project_staging_caddy_site(name),
               paths.project_alerts_dir(name)]
    user = pwd.getpwuid(os.geteuid()).pw_name
    blocked = [f"{f}: {user} cannot remove it, as its directory {f.parent} is not "
               f"writable by {user}. As the supervisor, remove it (sudo {_rm(f)} {f}) or "
               f"give the directory to deploy ({fix_command(f.parent)})"
               for f in removed
               if os.path.lexists(f) and not os.access(f.parent, os.W_OK | os.X_OK)]
    if any(os.path.lexists(f) for f in supply_chain_files(paths, name)):
        # forget_supply_chain removes them under locks it may have to make.
        locks = _nearest_existing(paths.supply_chain_govern(name).parent)
        if not os.access(locks, os.W_OK | os.X_OK):
            blocked.append(f"{locks}: {user} cannot make the supply-chain locks the "
                           f"removal of {name}'s supply-chain records takes there. As the "
                           f"supervisor, give the directory to deploy ({fix_command(locks)})")
    return blocked


def _nearest_existing(path: Path) -> Path:
    while not os.path.lexists(path) and path != path.parent:
        path = path.parent
    return path


def _rm(path: Path) -> str:
    return "rm -r" if path.is_dir() and not path.is_symlink() else "rm"


def run_project_delete(
    project_name: str, paths: BoxPaths, yes: bool = False, force: bool = False,
) -> int:
    """Delete a project: stop containers, remove Caddy config, delete files, deregister."""
    project_dir = paths.project_dir(project_name)
    if not project_dir.exists() and not is_registered(project_name, paths):
        print(f"ERROR: Project not found: {project_name}", file=sys.stderr)
        return 1

    if not yes:
        print(f"This will permanently delete project '{project_name}':")
        print("  - Stop and remove all containers (production and staging)")
        print(f"  - Delete {project_dir}, including its local backups")
        print("    (off-site copies stay until backup_remote_max_age expires them)")
        print("  - Remove Caddy site config")
        print("  - Remove health, deploy, pause, quarantine, scan, backup, update and supply-chain state")
        print("  - Deregister from project allowlist")
        if not confirm("project-delete"):
            return 1

    try:
        with project_lock(project_name, paths):
            return delete_locked(project_name, paths, force)
    except LockError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


def _teardown(project_name: str, paths: BoxPaths) -> list[str]:
    """compose down production and staging, and remove the images built for
    them. Returns the failures."""
    project_dir = paths.project_dir(project_name)
    failures: list[str] = []
    if paths.project_compose(project_name).exists():
        compose_files = ["compose.yml"]
        if paths.project_compose_override(project_name).exists():
            compose_files.append("compose.boxmunge.yml")
        try:
            compose_down(project_dir, compose_files=compose_files,
                         project_name=project_name, remove_orphans=True)
        except DockerError as e:
            failures.append(f"production: {e}")
    try:
        _staging_down(project_name, paths)
    except (DockerError, OSError) as e:
        failures.append(f"staging: {e}")
    # Only the images the platform built for this project: their names
    # (boxmunge.invalid/<compose-project>/...) belong to no one else.
    for compose_project in (project_name, f"{project_name}-staging"):
        try:
            remove_built_images(compose_project)
        except DockerError as e:
            failures.append(f"built images of {compose_project}: {e}")
    from boxmunge.project_builder import remove
    try:
        remove(project_name)
    except DockerError as e:
        failures.append(f"project builder: {e}")
    return failures


def _staging_down(project_name: str, paths: BoxPaths) -> None:
    """compose down staging, from the slot (a link planted in its place is
    refused, never followed). Raises DockerError or OSError."""
    if has_slot(paths, project_name):
        refuse_planted(paths, project_name)
        target = staging_target(paths, project_name)
        compose_down(target.cwd, remove_orphans=True, **target.kwargs())


class ContainersLeft(Exception):
    """Containers of the project still exist, so its data may still change."""


def _containers_left(project_name: str) -> list[str]:
    """Every container labelled for the project or its staging, whatever
    the compose files on disk say: `compose down` leaves `compose run`
    one-offs, and a retry after a forced delete has no files to go down."""
    return [c.name for p in (project_name, f"{project_name}-staging")
            for c in docker_containers.project_containers(p)]


def _remove_project_dir(project_name: str, project_dir: Path) -> None:
    """Containers' data belongs to their users (S+N on a remapped box); the
    helper empties it so the rest can be removed as deploy. The helper
    mounts only the directory it empties, once checked to lie below no
    link (data_helper.empty_under); and it is not used at all while any of the
    project's containers exists to plant one."""
    owned = container_owned_dirs(project_dir)
    if owned:
        left = _containers_left(project_name)
        if left:
            raise ContainersLeft(
                f"containers of '{project_name}' still exist ({', '.join(left)}) and could "
                f"change its data while it is removed. Remove them (docker rm -f "
                f"{' '.join(left)})")
        for path in owned:
            empty_under(f"{project_name}-delete", project_dir, path.relative_to(project_dir))
            # Still the container user's, and often 0700: deploy cannot list
            # it, which rmtree would, but may remove it from its own parent.
            rmdir_nofollow(path)
    rmtree_nofollow(project_dir)


def delete_locked(project_name: str, paths: BoxPaths, force: bool) -> int:
    """Tear down and remove the project. Caller holds the project lock."""
    from boxmunge.project_registry import require_ordinary_project
    try:
        require_ordinary_project(project_name, paths)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    refusal = migration_refusal(f"Deleting '{project_name}'", paths)
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        return 1
    blockers = unremovable_files(paths, project_name)
    if blockers:
        print(f"ERROR: Cannot delete '{project_name}': files it keeps outside its "
              f"directory cannot be removed.", file=sys.stderr)
        for line in blockers:
            print(f"  - {line}", file=sys.stderr)
        print("  Nothing was deleted; the containers are untouched. Fix the above and "
              "run project-delete again.", file=sys.stderr)
        log_error("project-delete", f"Refused, state not removable: {'; '.join(blockers)}",
                  paths, project=project_name)
        return 1
    if not _left_realm(project_name, paths):
        return 1
    failures = _teardown(project_name, paths)
    if failures:
        detail = "; ".join(failures)
        if not force:
            print(f"ERROR: Could not remove the containers of '{project_name}': {detail}",
                  file=sys.stderr)
            print("  Nothing was deleted; the compose files are kept so you can retry.\n"
                  "  Fix the cause and run project-delete again, or pass --force to "
                  "delete anyway (containers may be left running).", file=sys.stderr)
            log_error("project-delete", f"Teardown failed, nothing deleted: {detail}",
                      paths, project=project_name)
            return 1
        print(f"  WARN: --force: deleting despite teardown failure ({detail}). "
              f"Containers named '{project_name}-*' may still be running.")
        log_warning("project-delete", f"Forced delete despite teardown failure: {detail}",
                    paths, project=project_name)

    rc = 0
    removed_site = False
    for site in (paths.project_caddy_site(project_name),
                 paths.project_staging_caddy_site(project_name)):
        if os.path.lexists(site):
            unlink_nofollow(site)
            removed_site = True
    if removed_site:
        try:
            caddy_reload(paths.caddy, paths.state)
        except DockerError as e:
            print(f"ERROR: Caddy reload failed: {e}\n"
                  f"  The deleted project's routes stay live until the next "
                  f"successful reload.", file=sys.stderr)
            log_error("project-delete", f"Caddy reload failed: {e}",
                      paths, project=project_name)
            rc = 1

    project_dir = paths.project_dir(project_name)
    if project_dir.exists():
        try:
            _remove_project_dir(project_name, project_dir)
        except (ContainersLeft, DockerError, OSError, BindSourceError) as e:
            print(f"ERROR: Could not remove {project_dir}: {e}\n  The project is still "
                  f"registered. Fix the cause and run project-delete again.",
                  file=sys.stderr)
            log_error("project-delete", f"Removing the project directory failed: {e}",
                      paths, project=project_name)
            return 1

    try:
        record_deleted(paths, project_name)   # off-site expiry may now expire it fully
    except OSError as e:
        print(f"ERROR: Could not record the deletion of '{project_name}' for off-site "
              f"expiry: {e}\n  Its newest off-site snapshots are kept, with a nightly "
              f"warning. Fix the cause, then create "
              f"{deletion_record(paths, project_name)} (any content).", file=sys.stderr)
        log_error("project-delete", f"Recording the deletion failed: {e}", paths,
                  project=project_name)
        rc = 1

    try:
        remove_project_state(paths, project_name)
    except OSError as e:
        print(f"ERROR: Could not remove the state of '{project_name}': {e}\n  Its "
              f"containers and directory are gone; its registry entry is kept. Fix "
              f"the cause and run project-delete again.", file=sys.stderr)
        log_error("project-delete", f"Removing the project's state failed: {e}",
                  paths, project=project_name)
        return 1

    if is_registered(project_name, paths):
        registry_remove(project_name, paths)
    if not _end_access(paths, project_name):
        log_error("project-delete", "The project is deleted, but access to it has not ended",
                  paths, project=project_name)
        rc = 1

    log_operation("project-delete", "Project deleted", paths, project=project_name)
    print(f"Project '{project_name}' deleted.")
    _report_kept_volumes(project_name)
    return rc


def _left_realm(project_name: str, paths: BoxPaths) -> bool:
    """Leave the project's realm before anything is removed: the leave removes
    its identity env files from the project directory, and the last member
    project is refused (only `identity retire` ends a realm; --yes never does).
    A teardown that fails afterwards leaves the project out of its realm, with
    its gated routes closed, as a rerun expects."""
    from boxmunge.commands.identity_deploy import leave_before_delete
    from boxmunge.release_target import DeployRefused
    try:
        leave_before_delete(paths, project_name)
    except DeployRefused as e:
        print(f"ERROR: Cannot delete '{project_name}':\n{e}\n  Nothing was deleted; the "
              f"containers are untouched.", file=sys.stderr)
        log_error("project-delete", f"Refused, realm leave failed: {e}", paths,
                  project=project_name)
        return False
    return True


def _report_kept_volumes(project_name: str) -> None:
    """Named volumes outlive `compose down`, and a new project of the same
    name would mount their old data again: say which are kept."""
    try:
        volumes = [v for p in (project_name, f"{project_name}-staging")
                   for v in docker_containers.project_volumes(p)]
    except DockerError as e:
        print(f"  WARN: could not list the project's Docker volumes ({e}); any named "
              f"volumes were kept (`docker volume ls`).")
        return
    if volumes:
        print(f"  Docker volumes are kept, with their data: {', '.join(volumes)}. A new "
              f"project named '{project_name}' would mount them again. Remove them as "
              f"the supervisor with: docker volume rm {' '.join(volumes)}")


def cmd_project_delete(args: list[str]) -> None:
    # Strict: `project-delete foo --dry-run --yes` used to delete (audit
    # D-03). Any flag other than --yes and --force, including --dry-run,
    # is rejected.
    from boxmunge.commands.argv import parse_args, require_project_name
    parsed = parse_args(
        "project-delete", args, flags={"--yes", "--force"},
        min_positional=1, max_positional=1,
    )
    project = require_project_name("project-delete", parsed.positional[0], paths=BoxPaths())
    paths = BoxPaths()
    sys.exit(run_project_delete(
        project, paths, yes=parsed.has("--yes"), force=parsed.has("--force"),
    ))


def _end_access(paths, project) -> bool:
    if os.geteuid() != 0:
        return consent_snapshot_client.end(paths, project)
    try:
        end_project_access(paths, project)
        return True
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}\n  Access to '{project}' has not ended: its plugin grants and project keys are "
              f"still in force; run "
              f"`sudo {paths.bin / 'boxmunge-consent-snapshot'} remove {project}`", file=sys.stderr)
        return False
