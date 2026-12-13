# SPDX-License-Identifier: Apache-2.0
"""Rollback (D6): a migration in reverse, from a fresh inventory of the remapped daemon.

Nothing is blocked during the soak, so data recovery uses a fresh inventory:
everything the remapped daemon holds now (volumes and images created during
the soak included) goes back. Restart targets always come from the forward
journal's pre-quiesce inventory. The order matters: with both daemons
stopped, old-root volumes get their data back and every bind source is
unshifted before the old daemon starts, because the old daemon drops a
volume whose _data is missing and restarts restart-policy containers at
once. Volumes created during the soak are made in the old daemon after it
starts; nothing references them yet. A migration stopped before the daemon
switch is simply aborted. Every step is journalled before the next, so a
kill at any point is resumed by running userns-rollback again.
"""
from __future__ import annotations

import os
from pathlib import Path

from boxmunge.docker_run import run as _run
from boxmunge.cve.autofix_record import remap_patch_records
from boxmunge.image_pins import remap_image_pins
from boxmunge.log import log_file_only, log_warning
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths, InvalidProjectName
from boxmunge.project_registry import load_registered_projects
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.userns import offset as uo
from boxmunge.userns.bringup import (
    PlatformBringUpError, _held_all, bring_up, left_down, quiesce, startable,
)
from boxmunge.userns.daemon_ctl import DaemonControl, TimerControl, daemon_answers
from boxmunge.userns.durable import NotDurable, barrier
from boxmunge.userns.engine import Save, project_locks, shift_journalled
from boxmunge.userns.images import (
    IMAGES_DIR, load_all, pull_approved, pull_left_down, remove_tars, save_all,
)
from boxmunge.userns.inventory import Inventory, outermost, take_containers, take_inventory
from boxmunge.userns.marker import SHIM, clear_marker, migration_in_progress, set_marker
from boxmunge.userns.steps import report_back
from boxmunge.userns.journal import (
    FORWARD, ROLLBACK, Journal, State, finish_hint, load_journal, save_journal, state,
)
from boxmunge.userns.preflight import PreflightRefused, preflight
from boxmunge.userns.shift import Direction
from boxmunge.userns.switch import (
    MigrationError, back_to_prior, daemon_json_path, ensure_prior, read_daemon_json,
    remove_docker_tree, require_remapped, set_caddyfile_mode,
)
from boxmunge.userns.volumes import data_dir, move, recreate
from boxmunge.userns.ui_state import require_no_ui_state

COMPONENT = "userns-rollback"
_PLATFORM = frozenset({"caddy", "system"})


def _report_not_started(paths: BoxPaths, j: Journal) -> None:
    """Report soak projects/services outside the forward restart targets."""
    forward = Inventory.from_json(j.inventory)
    rollback = Inventory.from_json(j.rollback_inventory)
    running = {(c.compose_project, c.service or c.name)
               for c in forward.containers if c.running}
    projects = set(load_registered_projects(paths)) - {p for p, _ in running}
    projects.update(c.compose_project for c in rollback.containers
                    if c.running and (c.compose_project, c.service or c.name) not in running)
    projects -= _PLATFORM | {""} | _left_down_reasons(paths, forward, j, "rb-project").keys()
    # The names come from running compose stacks, so a hand-run stack's name
    # may be no valid project name: name it, and leave it out of project advice.
    for name in sorted(projects):
        try:
            paths.project_dir(name)
        except InvalidProjectName:
            notice = f"left down: {name} (a compose stack that is no boxmunge project; start it by hand)"
            print(notice)
            with log_file_only(paths):
                log_warning(COMPONENT, notice, paths)
            projects.discard(name)
    held, unreadable = _held_all(paths, sorted(projects))
    for project, reason in sorted((held | unreadable).items()):
        notice = f"left down: {project} ({reason})"
        print(notice)
        with log_file_only(paths):
            log_warning(COMPONENT, notice, paths)
    projects -= held.keys() | unreadable.keys()
    if not projects:
        return
    names = sorted(projects)
    commands = "; ".join(redeploy_or_bare(paths, name) for name in names)
    notice = (f"Not started (deployed after the migration began): {', '.join(names)}. "
              f"Their data is restored. Start each with: {commands}")
    print(notice)
    with log_file_only(paths):
        log_warning(COMPONENT, notice, paths)


def _abort(paths: BoxPaths, j: Journal, daemon: DaemonControl, timers: TimerControl,
           images_dir: Path, save: Save) -> Journal:
    """Before the switch nothing was carried: restart what was stopped. Also
    from `started`: an undone switch journals it, yet a project whose restart
    failed during the undo is still down. The box has run on since the
    inventory was taken, so only the services not running now are started, and
    never a project the health monitor stopped."""
    j.daemon_json = ensure_prior(paths, j.daemon_json, j.offset, daemon, j.daemon_json_owner)
    inv = Inventory.from_json(j.inventory)
    _bring_up(paths, inv, j, save, prefix="abort", only_stopped=True)
    _verify_running(paths, inv, j, "abort")
    remove_tars(images_dir)
    timers.restore(j.timers)
    clear_marker(paths)
    j.direction, j.phase, j.failed = ROLLBACK, "rolled-back", None
    save()
    report_back(paths, j, "abort", "userns migration abandoned before the switch", COMPONENT)
    _report_left_down(paths, inv, j, "abort")
    return j


def _left_down_reasons(paths: BoxPaths, inv: Inventory, j: Journal,
                      prefix: str) -> dict[str, str]:
    reasons = {}
    for project in sorted(inv.projects):
        status = j.items.get(f"{prefix}:{project}", "")
        if not paths.project_manifest(project).exists():
            reason = "no manifest; deleted during the soak"
        elif status.startswith("left"):
            reason = status.removeprefix("left ")
        elif status.startswith("failed"):
            reason = status
        else:
            continue
        reasons[project] = reason
    return reasons


def _report_left_down(paths: BoxPaths, inv: Inventory, j: Journal, prefix: str) -> None:
    """Make deliberate omissions visible without preventing recovery."""
    for project, reason in _left_down_reasons(paths, inv, j, prefix).items():
        notice = f"left down: {project} ({reason})"
        print(notice)
        with log_file_only(paths):
            log_warning(COMPONENT, notice, paths)


def _recovery_error(details: str, logs: set[str]) -> MigrationError:
    inspect = " ".join(f"Inspect `docker logs {name}`." for name in sorted(logs))
    return MigrationError(
        f"rollback did not bring back every recorded service: {details}. {inspect} "
        "Fix the cause of the startup error (a port already in use is the usual one). "
        "Project commands remain blocked while the migration marker is set. "
        f"Then re-run: {SHIM} userns-rollback")


def _bring_up(paths: BoxPaths, inv: Inventory, j: Journal, save: Save, *,
              prefix: str, only_stopped: bool = False) -> dict[str, str]:
    try:
        return bring_up(paths, inv, j, save, component=COMPONENT,
                        prefix=prefix, only_stopped=only_stopped)
    except PlatformBringUpError as e:
        logs = {c.name for c in inv.containers if c.compose_project == e.stack}
        raise _recovery_error(f"{e.stack}: failed: {e}",
                              logs or {f"boxmunge-{e.stack}"}) from e


def _verify_running(paths: BoxPaths, inv: Inventory, j: Journal, prefix: str) -> None:
    """Verify the platform and projects bring-up committed to start. Held,
    refused and deleted projects can stay down while rollback completes.
    A successful compose call is not proof the services still run; invalidate
    a stale `up` so another rollback attempt actually retries it."""
    projects = {p for p in inv.projects if paths.project_manifest(p).exists()
                and j.items.get(f"{prefix}:{p}") in ("up", "already running")}
    expected = [c for c in inv.containers
                if c.compose_project in _PLATFORM or (c.running and c.compose_project in projects)]
    current = take_containers(paths) if expected else []
    running = {(c.compose_project, c.service) for c in current if c.running and c.service}
    names = {c.name for c in current if c.running}
    missing: dict[str, set[str]] = {}
    for c in expected:
        present = ((c.compose_project, c.service) in running if c.service else c.name in names)
        if not present:
            missing.setdefault(c.compose_project, set()).add(c.service or c.name)
    failed = {}
    for project, services in missing.items():
        why = "services not running: " + ", ".join(sorted(services))
        failed[project] = f"failed: {why}"
        if project in inv.projects:
            j.items[f"{prefix}:{project}"] = failed[project]
    if failed:
        details = "; ".join(f"{p}: {why}" for p, why in sorted(failed.items()))
        logs = {c.name for c in current if c.compose_project in failed}
        found = {(c.compose_project, c.service) for c in current}
        logs.update(c.name for c in expected if c.compose_project in failed
                    and (c.compose_project, c.service) not in found)
        raise _recovery_error(details, logs)


def _verify_prior_store(j: Journal) -> None:
    info = uo.docker_info()
    got = (info.get("Driver"), uo.driver_type(info),
           "name=userns" in (info.get("SecurityOptions") or []))
    want = (j.prior_store["driver"], j.prior_store["driver_type"], False)
    if got != want:
        raise MigrationError(f"the daemon came back as {got}, not the prior store {want}")


def _where(old_root: Path, name: str) -> str:
    """Where a volume of the remapped daemon goes back to: an old-root
    volume whose data left (`old`), one whose data never left (`stayed`:
    the migration stopped before moving it), or one made during the soak."""
    if not (old_root / "volumes" / name).is_dir():
        return "soak"
    return "stayed" if os.path.lexists(data_dir(old_root, name)) else "old"


def _unfinished(j: Journal, item: str, key: str) -> str | None:
    """The forward shift's setuid list, as a seed, only for a tree whose
    forward shift never finished: a kill inside it may have cleared a bit.
    A finished one's list is stale (the soak changed the tree since)."""
    return None if j.items.get(item) == "shifted" else key


def _restore_data(paths: BoxPaths, j: Journal, rinv: Inventory, finv: Inventory,
                  old_root: Path, new_root: Path, save: Save) -> None:
    for v in rinv.volumes:
        if v.anonymous:
            continue
        key = f"rb-volume:{v.name}"
        if j.items.get(key) is None:
            j.items[key] = _where(old_root, v.name)
            save()
        if j.items[key] == "old":
            move(new_root, old_root, v.name)
            j.items[key] = "moved"
            save()
        if j.items[key] == "moved":
            tree = data_dir(old_root, v.name)
            forward = str(data_dir(new_root, v.name))
            shift_journalled(j, tree, Direction.INVERSE, save, f"rb:{tree}",
                             seed=_unfinished(j, f"volume:{v.name}", forward))
            j.items[key] = "restored"
            save()
    for source in outermost(set(rinv.data_binds()) | set(finv.data_binds())):
        key = f"rb-bind:{source}"
        if j.items.get(key) != "restored" and os.path.lexists(source):
            shift_journalled(j, Path(source), Direction.INVERSE, save, f"rb:{source}",
                             seed=_unfinished(j, f"bind:{source}", source))
            j.items[key] = "restored"
            save()
    if j.items.get("caddyfile") == "0644" and j.caddyfile_mode is not None \
            and j.items.get("rb-caddyfile") != "restored":
        set_caddyfile_mode(paths, j.caddyfile_mode)
        j.items["rb-caddyfile"] = "restored"
        save()


def _soak_volumes(j: Journal, rinv: Inventory, old_root: Path, new_root: Path,
                  save: Save) -> None:
    for v in rinv.volumes:
        key = f"rb-volume:{v.name}"
        if j.items.get(key) in ("soak", "soak-created"):
            recreate(v)  # again on a resume, as in the forward migration
            j.items[key] = "soak-created"
            save()
            move(new_root, old_root, v.name)
            j.items[key] = "soak-moved"
            save()
        if j.items.get(key) == "soak-moved":
            tree = data_dir(old_root, v.name)
            shift_journalled(j, tree, Direction.INVERSE, save, f"rb:{tree}")
            j.items[key] = "soak-restored"
            save()


def _remove_remapped_containers() -> None:
    """Nothing needs the remapped daemon's containers or networks again (the bring-up
    recreates from compose on the old daemon, and the remapped root goes).
    Removed, a reboot during the restore cannot have their restart policies
    start them on data that is only partly unshifted."""
    ids = _run(["docker", "ps", "-aq", "--no-trunc"], capture=True).stdout.split()
    if ids:
        _run(["docker", "rm", "-f", *ids], capture=True, timeout=900)
    # Its networks too, so no bridge of theirs outlives the remapped root.
    nets = _run(["docker", "network", "ls", "-q", "--filter", "type=custom"],
                capture=True).stdout.split()
    if nets:
        _run(["docker", "network", "rm", *nets], capture=True)


def _leftovers(paths: BoxPaths, j: Journal, save: Save) -> None:
    """Old-root containers of projects deleted during the soak were started
    by their restart policies; remove them (and their soak-only volumes)."""
    projects = set(load_registered_projects(paths))
    for c in take_containers(paths):
        if c.compose_project in projects | _PLATFORM:
            continue
        _run(["docker", "rm", "-f", c.id], capture=True)
        j.items[f"rb-removed:{c.name}"] = f"removed (compose project {c.compose_project or '-'})"
        save()
        for m in c.mounts:
            if m.type == "volume" and j.items.get(f"rb-volume:{m.name}") == "soak-restored":
                _run(["docker", "volume", "rm", m.name], capture=True)
                j.items[f"rb-removed:volume:{m.name}"] = "removed"
                save()


def _start(paths: BoxPaths, j: Journal, daemon: DaemonControl, images_dir: Path) -> Journal:
    """Inventory the remapped daemon and run the inverse preflight (again
    on every resume before the quiesce: the soak goes on until then)."""
    _refuse_soak_edit(j)
    if not daemon_answers():
        daemon.start()
    require_remapped(paths, j.offset)
    inv = take_inventory(paths)
    if j.rollback_inventory:
        inv = inv.with_running_from(Inventory.from_json(j.rollback_inventory))
    report = preflight(paths, inv, direction=ROLLBACK, offset=j.offset,
                       images_dir=images_dir, scan_images=False,
                       extra_binds=Inventory.from_json(j.inventory).data_binds())
    print(report.text())
    if not report.ok:
        raise PreflightRefused(report)
    if j.direction == FORWARD:
        j.direction, j.phase = ROLLBACK, "rb-started"
    j.rollback_inventory = inv.to_json()
    return j


def _refuse_soak_edit(j: Journal) -> None:
    """Putting the original daemon.json back would drop a change made to
    the migration's one during the soak, silently: the operator decides."""
    from boxmunge.userns.daemon_config import merged_daemon_json
    ours = merged_daemon_json(j.daemon_json.encode() if j.daemon_json is not None
                              else None).decode()
    if read_daemon_json() != ours:
        raise MigrationError(
            f"{daemon_json_path()} changed since the migration wrote it; rolling back puts "
            f"the original back and would drop that change. Make the same change to the "
            f"original too (the journal holds it), or put back the migration's own file, "
            f"then run userns-rollback again")


def _refuse(j: Journal | None) -> Journal:
    if state(j) not in (State.MIGRATING, State.APPLIED, State.ROLLING_BACK, State.ROLLED_BACK):
        raise MigrationError(f"cannot roll back: {finish_hint(j)}")
    return j


def _reverse(paths: BoxPaths, j: Journal, daemon: DaemonControl, timers: TimerControl,
             rb_images: Path, save: Save) -> tuple[Inventory, dict[str, str]]:
    """Back onto the old store; the forward inventory and the bring-up's
    results."""
    rinv, finv = Inventory.from_json(j.rollback_inventory), Inventory.from_json(j.inventory)
    old_root = Path(finv.root)
    new_root = old_root / f"{j.offset}.{j.offset}"
    if not j.reached("rb-quiesced"):
        # Again on a resume: the fresh inventory may hold an image made since.
        save_all(rinv.images, j, rb_images, save, prefix="rb-image")
        j.phase = "rb-saved"
        save()
        set_marker(paths, "userns-rollback")
        timers.stop_all()  # persistent: only once the marker says why
        quiesce(rinv)
        _remove_remapped_containers()
        daemon.stop()
        j.phase = "rb-quiesced"
        save()
    if not j.reached("rb-restored"):
        daemon.stop()  # again on a resume: a reboot starts the remapped daemon
        _restore_data(paths, j, rinv, finv, old_root, new_root, save)
        j.phase = "rb-restored"
        save()
    if not j.reached("rb-switched"):
        back_to_prior(paths, j.daemon_json, j.offset, daemon, j.daemon_json_owner)
        _verify_prior_store(j)
        j.phase = "rb-switched"
        save()
    if not daemon_answers():
        daemon.start()
    if not j.reached("rb-rebuilt"):
        _soak_volumes(j, rinv, old_root, new_root, save)
        load_all(rinv.images, j, rb_images, save, prefix="rb-image")
        pull_approved(paths, startable(paths, finv), j, save, prefix="rb-image")
        moved = {i.id: j.image_map[i.id] for i in rinv.images if i.id in j.image_map}
        remap_image_pins(paths, rinv.projects, moved)
        remap_patch_records(paths, rinv.projects, moved)
        _leftovers(paths, j, save)
        j.phase = "rb-rebuilt"
        save()
    results = _bring_up(paths, finv, j, save, prefix="rb-project")
    _verify_running(paths, finv, j, "rb-project")
    if new_root.is_dir() and not new_root.is_symlink():
        remove_docker_tree(new_root)
    return finv, results


def rollback(paths: BoxPaths, *, daemon: DaemonControl, timers: TimerControl,
             images_dir: Path = IMAGES_DIR) -> Journal:
    """Undo an uncommitted or interrupted migration, or return its completed
    journal unchanged. Caller: root with upgrade.lock."""
    j = load_journal(paths)
    # A completed journal is a receipt, including any failed project starts.
    # Do not recheck the daemon, take locks, rewrite it, or repeat side effects.
    if state(j) is State.ROLLED_BACK:
        return j
    require_no_ui_state(paths)
    j = _refuse(j)
    if not j.inventory or "containers" not in j.inventory:
        raise MigrationError(
            "cannot roll back: the journal has no forward inventory, so the services "
            "running before quiesce cannot be determined. Restore an intact copy of this "
            "migration's journal before re-running userns-rollback; do not use the current "
            "daemon's running set as a substitute.")
    journal = j

    def save() -> None:
        barrier(paths, journal, images_dir)
        save_journal(paths, journal)

    with project_locks(paths, sorted(load_registered_projects(paths)),
                       not_started="This rollback did not start; re-run "
                       "userns-rollback when it has finished."):
        aborting = j.direction == FORWARD and not j.reached("switched")
        if not aborting and (j.direction == FORWARD or not j.reached("rb-quiesced")):
            _start(paths, j, daemon, images_dir)
            save()
        try:
            j.failed = None
            if aborting:
                return _abort(paths, j, daemon, timers, images_dir, save)
            inv, results = _reverse(paths, j, daemon, timers, images_dir / "rollback", save)
            remove_tars(images_dir)
            timers.restore(j.timers)
            clear_marker(paths)
            # After the timers and the marker: a slow registry keeps no
            # backup off and refuses no project command. Still under the locks.
            pull_left_down(paths, left_down(paths, inv), results, j, save,
                           project_prefix="rb-project", prefix="rb-image")
            j.phase = "rolled-back"
            save()
        except BaseException as e:
            j.failed = f"{j.phase}: {e}"
            if not isinstance(e, NotDurable):  # else the journal stays where the disk is
                save_journal(paths, j)
            held = ("The marker is set, so every project command refuses, and the boxmunge "
                    "timers stay stopped. " if migration_in_progress(paths) else "")
            notify(paths, "userns rollback stopped", f"Stopped after {j.phase}: {e}. {held}"
                   f"Fix the cause, then re-run userns-rollback to resume.",
                   component=COMPONENT, priority=1)
            raise
    report_back(paths, j, "rb-project", "userns migration rolled back", COMPONENT)
    _report_left_down(paths, inv, j, "rb-project")
    _report_not_started(paths, j)
    return j
