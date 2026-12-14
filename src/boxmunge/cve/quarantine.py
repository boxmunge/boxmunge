# SPDX-License-Identifier: Apache-2.0
"""CVE-quarantine action primitives.

Quarantine takes a project offline in response to a policy decision
(QUARANTINE disposition). It is the policy-initiated counterpart to the
operator-initiated `pause` flow in boxmunge.pause: same shape of work
(swap Caddy site to maintenance, stop containers), distinct state file
(`<project>.quarantined.json`), distinct lifecycle (lifted only via
`boxmunge security resume`, not via `resume`).

Pause and quarantine are orthogonal — a project may be paused, quarantined,
both, or neither. They share the maintenance Caddyfile fragment renderer
(reused from boxmunge.pause) and the same compose+caddy primitives from
boxmunge.docker.

Order of operations matches pause: write state FIRST so any subsequent
failure leaves the project marked quarantined and a retry can converge;
swap Caddy BEFORE stopping containers so visitors never see "504 Bad
Gateway" between container stop and Caddy reload.

The record carries ``action_complete``: false until the maintenance page
is routed AND the containers are stopped with their restart policies set
to "no" (the originals are saved in the record and restored on lift). Every scan of a quarantined
project calls ``reassert_quarantine``, so a partially failed action is
retried until it completes (audit B-03) and drift (a container someone
started) is undone.
"""
from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from boxmunge.cve.exploited import ExploitedSource
from boxmunge.cve.policy import FindingDisposition
from boxmunge.cve.security_policy import policy_problem
from boxmunge import restart_hold
from boxmunge.compose_guard import compose_up_checked
from boxmunge.docker import DockerError, caddy_reload
from boxmunge.compose_stop import compose_stop
from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import mkdir_p_deploy, read_text_nofollow_or_none, unlink_nofollow
from boxmunge.pause import (
    hand_over_restart_policies, is_paused, render_maintenance_caddy_config,
)
from boxmunge.paths import BoxPaths

_LOGGER = logging.getLogger("boxmunge")


def _extra(
    project: str | None = None, detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Structured-extras helper for cve-quarantine events."""
    return {"component": "cve-quarantine", "project": project, "detail": detail}


class QuarantineError(Exception):
    """Quarantine action could not complete."""


# Every field write_quarantine_state stores as text.
QUARANTINE_TEXT_FIELDS = (
    "quarantined_at", "cve_id", "severity", "effective_severity", "explanation", "image_ref",
)


def _listing_problem(stored: Any) -> bool:
    values = {s.value for s in ExploitedSource}
    return not (isinstance(stored, dict) and all(
        isinstance(srcs, list) and all(v in values for v in srcs)
        for srcs in stored.values()))


def recorded_exploited_by(record: Mapping[str, Any]) -> dict[str, frozenset[ExploitedSource]]:
    """The sources that listed each CVE of the quarantine (a checked record's).

    A record without the field predates 0.12, when CISA was the only source,
    and the CISA rule (lift_rule.check_kev_for_lift) already judges that: so
    it reads as listing nothing here."""
    return {cve: frozenset(ExploitedSource(v) for v in srcs)
            for cve, srcs in record.get("exploited_by", {}).items()}


def checked_quarantine_record(state: dict[str, Any] | None, path: Path) -> dict[str, Any]:
    """*state* if it holds what write_quarantine_state writes; otherwise
    QuarantineError naming the file. action_complete may be absent: records
    from before it existed lack it, and count as incomplete."""
    if not isinstance(state, dict):
        raise QuarantineError(f"Quarantine state {path} is not a JSON object")
    bad = [key for key in QUARANTINE_TEXT_FIELDS if not isinstance(state.get(key), str)]
    if "action_complete" in state and not isinstance(state["action_complete"], bool):
        bad.append("action_complete")
    # Absent from records written before it was kept; then the policy at the time is unknown.
    if "policy" in state and policy_problem(state["policy"]):
        bad.append("policy")
    # Absent from records written before sources were kept: CISA was the only one.
    if "exploited_by" in state and _listing_problem(state["exploited_by"]):
        bad.append("exploited_by")
    if bad:
        raise QuarantineError(
            f"Quarantine state {path} is corrupt ({', '.join(bad)} missing or of the wrong "
            f"type). Repair the file or restore it from a backup; it also holds the restart "
            f"policies that lifting the quarantine gives back.")
    return state


# ---------- state primitives ----------


def is_quarantined(project_name: str, paths: BoxPaths) -> bool:
    """True if the project has been CVE-quarantined: anything is at its
    record's name, a link included (reading the record then refuses it)."""
    return os.path.lexists(paths.project_quarantine_state(project_name))


def read_quarantine_state(
    project_name: str, paths: BoxPaths,
) -> dict[str, Any] | None:
    """Return the quarantine state dict, or None if not quarantined."""
    path = paths.project_quarantine_state(project_name)
    try:
        raw = read_text_nofollow_or_none(path)
        if raw is None:
            return None
        state = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
        raise QuarantineError(f"Cannot read quarantine state {path}: {e}") from e
    if not isinstance(state, dict):
        raise QuarantineError(f"Quarantine state {path} is not a JSON object")
    return state


def _write_record(project_name: str, paths: BoxPaths, data: dict[str, Any]) -> None:
    state_path = paths.project_quarantine_state(project_name)
    try:
        mkdir_p_deploy(state_path.parent)
        atomic_write_text(state_path, json.dumps(data, indent=2) + "\n")
    except OSError as e:
        raise QuarantineError(
            f"Failed to write quarantine state for {project_name!r}: {e}",
        ) from e


def write_quarantine_state(
    project_name: str,
    paths: BoxPaths,
    *,
    headline: FindingDisposition,
    exploited_by: Mapping[str, frozenset[ExploitedSource]],
    image_ref: str,
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Record quarantine state with ``action_complete: false``; return it.

    `headline` is the most-severe FindingDisposition that triggered the
    quarantine; `exploited_by` the known-exploited sources that list each
    quarantine-level CVE, kept so a lift can judge a source that is stale; `policy` the security policy it was judged under
    (cve.security_policy), kept so a later release that lifts the quarantine
    can be shown to have relaxed it. Overwrites existing state with the new headline if called
    again; the action is then incomplete until re-asserted.
    """
    data: dict[str, Any] = {
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
        "cve_id": headline.finding.cve_id,
        "severity": headline.base_severity.value,
        "effective_severity": headline.effective_severity.value,
        "explanation": headline.explanation,
        "image_ref": image_ref,
        "exploited_by": {cve: sorted(s.value for s in srcs)
                         for cve, srcs in sorted(exploited_by.items())},
        "policy": policy,
        "action_complete": False,
    }
    _write_record(project_name, paths, data)
    return data


def quarantine_action_complete(project_name: str, paths: BoxPaths) -> bool:
    """True iff the record says the maintenance page and stop both landed.

    A record without the field predates it and is treated as incomplete,
    so the next scan re-asserts it.
    """
    state = read_quarantine_state(project_name, paths)
    return bool(state and state.get("action_complete") is True)


def mark_quarantine_incomplete(project_name: str, paths: BoxPaths) -> None:
    """Record that the action no longer holds (a lift half undid it), so
    the next scan re-asserts it and nothing reads it as complete."""
    state = read_quarantine_state(project_name, paths)
    if state is None:
        raise QuarantineError(f"cannot mark the quarantine of {project_name!r}: no record")
    _write_record(project_name, paths, {**state, "action_complete": False})


# Quarantine record field: {CVE: when its KEV withdrawal was recorded} for
# each withdrawal whose hold this quarantine has announced
# (commands/kev_withdrawal). The hold itself follows the withdrawals file.
KEV_WITHDRAWAL_HOLD = "held_for_kev_withdrawal"


def hold_for_kev_withdrawal(
    project_name: str, paths: BoxPaths, announced: dict[str, str],
) -> None:
    """Record which KEV withdrawal holds this quarantine has announced."""
    state = read_quarantine_state(project_name, paths)
    if state is None:
        raise QuarantineError(f"cannot hold the quarantine of {project_name!r}: no record")
    _write_record(project_name, paths, {**state, KEV_WITHDRAWAL_HOLD: announced})


def clear_quarantine_state(project_name: str, paths: BoxPaths) -> None:
    """Remove the quarantine state file. Idempotent (no-op if missing)."""
    unlink_nofollow(paths.project_quarantine_state(project_name), missing_ok=True)


# ---------- compound actions ----------


def quarantine_project(
    project_name: str,
    paths: BoxPaths,
    *,
    project_dir: Path,
    hosts: list[str],
    compose_files: list[str],
    headline: FindingDisposition,
    exploited_by: Mapping[str, frozenset[ExploitedSource]],
    image_ref: str,
    policy: dict[str, Any],
) -> None:
    """Perform the full quarantine action.

    1. Write the quarantine record FIRST (``action_complete: false``) so any
       later failure leaves the project marked quarantined; the next scan
       re-asserts it (see ``reassert_quarantine``).
    2-4. ``reassert_quarantine``: maintenance page, Caddy reload, stop.

    On any step failure after step 1, raises QuarantineError but leaves
    the record in place — the project is quarantined-with-issues, never
    silently not-quarantined.
    """
    already = is_quarantined(project_name, paths)
    if already:
        _LOGGER.info(
            "quarantine: re-asserting on already-quarantined project %s "
            "(new headline %s)", project_name, headline.finding.cve_id,
            extra=_extra(
                project=project_name,
                detail={
                    "cve_id": headline.finding.cve_id,
                    "severity": headline.effective_severity.value,
                    "image_ref": image_ref,
                    "re_assert": True,
                },
            ),
        )
    else:
        _LOGGER.info(
            "quarantine: firing on %s (headline %s, image %s)",
            project_name, headline.finding.cve_id, image_ref,
            extra=_extra(
                project=project_name,
                detail={
                    "cve_id": headline.finding.cve_id,
                    "severity": headline.effective_severity.value,
                    "image_ref": image_ref,
                },
            ),
        )

    # 1. State file FIRST.
    state = write_quarantine_state(
        project_name, paths,
        headline=headline,
        exploited_by=exploited_by,
        image_ref=image_ref,
        policy=policy,
    )
    _complete_action(
        project_name, paths, state,
        project_dir=project_dir, hosts=hosts, compose_files=compose_files,
    )


def reassert_quarantine(
    project_name: str,
    paths: BoxPaths,
    *,
    project_dir: Path,
    hosts: list[str],
    compose_files: list[str],
) -> None:
    """Bring an existing quarantine record's action to completion.

    Order (matches pause flow — visitors should never see "504 Bad Gateway"):
    route the maintenance page, reload Caddy, then stop the containers.
    Idempotent and safe to call on every scan. Marks the record
    ``action_complete: true`` only once every step succeeded.
    """
    state = read_quarantine_state(project_name, paths)
    if state is None:
        raise QuarantineError(
            f"cannot re-assert quarantine for {project_name!r}: no record",
        )
    _complete_action(
        project_name, paths, state,
        project_dir=project_dir, hosts=hosts, compose_files=compose_files,
    )


def _complete_action(
    project_name: str,
    paths: BoxPaths,
    state: dict[str, Any],
    *,
    project_dir: Path,
    hosts: list[str],
    compose_files: list[str],
) -> None:
    """Steps 2-4 of the action, then mark the record complete."""
    # 2. Render maintenance Caddy site config and write atomically.
    try:
        site_conf = render_maintenance_caddy_config(hosts)
        atomic_write_text(
            paths.project_caddy_site(project_name), site_conf, mode=0o644,
        )
    except (OSError, ValueError) as e:
        raise QuarantineError(
            f"Failed to write maintenance Caddy config for "
            f"{project_name!r}: {e}",
        ) from e

    # 3. Reload Caddy so the maintenance page goes live.
    try:
        caddy_reload(paths.caddy, paths.state)
    except DockerError as e:
        raise QuarantineError(
            f"Failed to reload Caddy after writing maintenance config "
            f"for {project_name!r}: {e}",
        ) from e

    # 4. Stop containers (Caddy is already serving the maintenance page).
    try:
        compose_stop(project_dir, compose_files=compose_files,
                     project_name=project_name)
    except DockerError as e:
        raise QuarantineError(
            f"Failed to stop containers for {project_name!r}: {e}",
        ) from e

    # 5. Hold the stop across a Docker daemon restart or reboot (B-19).
    state = _pin_restart_policies(project_name, paths, state)

    # 6. A staging copy runs the same release and secrets: it goes down with
    # production. Only as the quarantine lands: a stage made afterwards is
    # scanned before it starts (quarantine_gate) and is how a fix is tested.
    if state.get("action_complete") is not True:
        from boxmunge.commands.unstage_cmd import take_down_with_project
        cause = take_down_with_project(project_name, paths, component="cve-scan",
                                       why="the project is quarantined")
        if cause is not None:
            raise QuarantineError(
                f"Failed to take staging down for {project_name!r}: {cause}. Run "
                f"'unstage {project_name}' to finish it; the next scan tries again")

    if state.get("action_complete") is not True:
        state = {**state, "action_complete": True}
    _write_record(project_name, paths, state)
    _LOGGER.info(
        "quarantine: %s offline behind maintenance page",
        project_name,
        extra=_extra(project=project_name),
    )


def _pin_restart_policies(
    project_name: str, paths: BoxPaths, state: dict[str, Any],
) -> dict[str, Any]:
    """Hold the project's containers at restart policy "no" (B-19); return
    the record with each container's original policy saved for the lift.
    The originals are written to the record before any policy changes."""
    def persist(saved: dict[str, str]) -> None:
        _write_record(project_name, paths, {**state, "restart_policies": saved})
    try:
        saved = restart_hold.hold(project_name, state.get("restart_policies") or {}, persist)
    except DockerError as e:
        raise QuarantineError(
            f"Failed to disable restart policies for {project_name!r}: {e}",
        ) from e
    return {**state, "restart_policies": saved}


def hold_restart_policies(project_name: str, paths: BoxPaths) -> None:
    """Hold the quarantined project's containers at restart policy "no"
    again (the daemon now answering may not be the one that was held).
    Raises QuarantineError."""
    state = read_quarantine_state(project_name, paths)
    if state is None:
        raise QuarantineError(f"{project_name!r} has no quarantine record to hold for")
    _pin_restart_policies(project_name, paths, state)


def _restore_restart_policies(project_name: str, state: dict[str, Any],
                              restore: Mapping[str, str] | None = None) -> None:
    """Give each still-existing container its pre-quarantine policy back,
    or the policies in ``restore`` instead."""
    saved = (state.get("restart_policies") or {}) if restore is None else restore
    try:
        restart_hold.release(project_name, saved)
    except DockerError as e:
        raise QuarantineError(
            f"Failed to restore restart policies for {project_name!r}: {e}",
        ) from e


def lift_quarantine(
    project_name: str,
    paths: BoxPaths,
    *,
    project_caddy_site_content: str | None,
    compose_files: list[str],
    restore: Mapping[str, str] | None = None,
    txn: str | None = None,
    component: str = "security-resume",
    after_start: Callable[[], None] | None = None,
) -> None:
    """Lift quarantine and restore normal serving.

    Steps:
    1. Atomic-write the regenerated normal site config to
       project_caddy_site.
    2. caddy_reload.
    3. Restore the saved restart policies, then compose_up WITHOUT a build,
       so the exact images the resume re-scan cleared come back (B-20).
    4. Clear the quarantine state file (LAST — only after restart succeeds).

    A deploy that shipped a fix (commands/quarantine_gate) lifts it at the
    end of its install transaction ``txn``, and has the policies to
    ``restore``: its release's own, since the saved ones may be an earlier
    release's. The up then starts nothing new, and ``after_start`` checks
    that (it raises QuarantineError if the up moved a container onto an
    image that was not scanned); the state is cleared only after it passes.

    ``project_caddy_site_content=None`` lifts the quarantine but leaves the
    project down: the maintenance page stays and nothing starts. Used when
    the project is also paused — pause is lifted only by `resume` (B-20) —
    or the health monitor stopped it (commands/quarantine_lift.start_hold).

    The caller is responsible for regenerating the normal Caddyfile
    fragment (the resume command does this via existing helpers) and
    passing that rendered string as `project_caddy_site_content`. We
    don't reach into the manifest from here — keep this module
    compose+state focused.

    On any step failure, raises QuarantineError. State file is NOT
    cleared on failure — operator should retry once they've fixed the
    issue.

    Idempotent: if already not quarantined, no-op.
    """
    if not is_quarantined(project_name, paths):
        _LOGGER.info(
            "quarantine: lift requested for %s but not quarantined — no-op",
            project_name,
            extra=_extra(project=project_name),
        )
        return

    _LOGGER.info(
        "quarantine: lifting on %s", project_name,
        extra=_extra(project=project_name),
    )
    state = read_quarantine_state(project_name, paths) or {}

    if project_caddy_site_content is None:
        # Left down: keep the maintenance page and the stop. A pause takes
        # the held originals over, so `resume` gives them back. The health
        # monitor's stop holds none (it removes the containers): one that is
        # left gets its own policy back, as after any monitor stop.
        if is_paused(project_name, paths):
            hand_over_restart_policies(project_name, paths,
                                       state.get("restart_policies") or {})
        else:
            _restore_restart_policies(project_name, state)
        clear_quarantine_state(project_name, paths)
        _LOGGER.info(
            "quarantine: %s lifted; project stays down", project_name,
            extra=_extra(project=project_name),
        )
        return

    # 1. Restore normal Caddy site config.
    try:
        atomic_write_text(
            paths.project_caddy_site(project_name),
            project_caddy_site_content,
            mode=0o644,
        )
    except OSError as e:
        raise QuarantineError(
            f"Failed to restore Caddy site for {project_name!r}: {e}",
        ) from e

    # 2. Reload Caddy so the restored config goes live.
    try:
        caddy_reload(paths.caddy, paths.state)
    except DockerError as e:
        raise QuarantineError(
            f"Failed to reload Caddy after restoring site config "
            f"for {project_name!r}: {e}",
        ) from e

    # 3. Restart containers, with their own restart policies back.
    _restore_restart_policies(project_name, state, restore)
    try:
        # Only the local images that were scanned: no start pulls or builds.
        compose_up_checked(paths, project_name, component=component,
                           compose_files=compose_files, txn=txn)
    except DockerError as e:
        raise QuarantineError(
            f"Failed to restart containers for {project_name!r}: {e}",
        ) from e

    if after_start is not None:
        after_start()

    # 4. Only now clear state — surviving past compose_up means the
    #    project is genuinely back online.
    clear_quarantine_state(project_name, paths)
    _LOGGER.info(
        "quarantine: %s lifted, back online", project_name,
        extra=_extra(project=project_name),
    )
