# SPDX-License-Identifier: Apache-2.0
"""The nightly rebuild of the installed release when an approved base moves.

container-update calls rebuild_after_update for each user project it
updated (status succeeded or no_change), under the project lock it updated
under, after the registry services and before the nightly autofix, while
the autofix window is open. `container_updates.enabled: false` (host or
project) turns it off with the rest of container-update.

The gate (supply_chain.gate.plan_bases) probes each tracked base, records
what it saw and judges it under the project's cooldown. When a base moves
(supply_chain.rebuild.moved_bases), rebuild_installed_locked runs the full
deploy path on the INSTALLED release: a bundle project's release in its
project dir (deploy.redeploy_installed), a git project's installed commit
SHA (git_deploy.deploy_git_locked), never its ref name. Inside it
(release_digests.rebuilding_on) the build resolves each tracked base to
the digest the gate passed, or its approved one: build, the deploy guard's
scan, user decisions, start, health and the deploy path's own rules on a
failure. The switch clears the project's autofix pins (a release switch;
autofix repatches on its next scan). On success the moved bases are
approved by the gate's `how` (cooldown, verified, skip_cooldown); on a
failure each moved digest is marked failed, not offered again, and a
notice says what failed and names the redeploy command.
"""
from __future__ import annotations

import io
import re
import sys
from collections.abc import Callable, Mapping
from contextlib import redirect_stderr
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, TextIO

from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.notify import notify
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.release import ReleaseStateError, live_ref
from boxmunge.state import StateError
from boxmunge.supply_chain import rebuild
from boxmunge.supply_chain.decisions import pinned_services
from boxmunge.supply_chain.gate import StepKind, no_publishers_trusted, plan_bases
from boxmunge.supply_chain.ledger import How, Ledger, read_ledger, update_ledger
from boxmunge.supply_chain.registry_probe import probe_digest
from boxmunge.supply_chain.release_digests import rebuilding_on

if TYPE_CHECKING:
    from boxmunge.container_update_targets import UpdateTarget
    from boxmunge.paths import BoxPaths

COMPONENT = "rebuild-bases"
# Container-update statuses after which the bases are judged: the update
# ran to its end and the project runs its approved release.
_AFTER = frozenset({"succeeded", "no_change"})
_SHA = re.compile(r"[0-9a-f]{40}")
# A log record on stderr (boxmunge.log), not the deploy's own message.
_LOG_LINE = re.compile(r"\d{4}-\d\d-\d\dT\S+ [A-Z]+ ")
_WHY_KEPT = 1500


def _now() -> datetime:
    return datetime.now(timezone.utc)


class _Tee(io.TextIOBase):
    """stderr as it was, and a copy of it for the failure notice."""

    def __init__(self, through: TextIO) -> None:
        self.through, self.kept = through, io.StringIO()

    def write(self, text: str) -> int:
        self.kept.write(text)
        return self.through.write(text)

    def flush(self) -> None:
        self.through.flush()


def _deploy_installed(paths: BoxPaths, project: str, component: str) -> int:
    """The deploy path on the installed release: a git project's installed
    commit (its SHA, never a ref), else the bundle release in place."""
    from boxmunge.commands.deploy import deploy_eligible, redeploy_installed
    if not deploy_eligible(project, paths):
        return 1
    if not (paths.project_dir(project) / "repo").exists():
        return redeploy_installed(project, paths, None, False, False, component, pull=True)
    from boxmunge.commands.git_deploy import GitDeploy, deploy_git_locked
    try:
        sha = live_ref(paths, project)
    except (ReleaseStateError, StateError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if not _SHA.fullmatch(sha):
        print(f"ERROR: {project}'s installed release is recorded as {sha!r}, not a commit "
              f"SHA, so the rebuild cannot name the commit that runs", file=sys.stderr)
        return 1
    return deploy_git_locked(project, paths, GitDeploy(sha=sha, source="git",
                                                       component=component, pull=True))


def _what_failed(stderr: str, rc: int) -> str:
    """The deploy's own error text, from its first ERROR on, without the
    log records (the log has those), at most _WHY_KEPT characters."""
    lines = [line for line in stderr.splitlines() if not _LOG_LINE.match(line)]
    start = next((i for i, line in enumerate(lines) if "ERROR" in line), None)
    if start is None:
        return f"the deploy path exited {rc} (its output is in the journal)"
    text = "\n".join(lines[start:]).strip()
    return text if len(text) <= _WHY_KEPT else text[:_WHY_KEPT] + " [...]"


def rebuild_installed_locked(paths: BoxPaths, project: str,
                             bases: Mapping[str, Mapping[str, str]], *,
                             hows: Mapping[str, Mapping[str, How]],
                             component: str = COMPONENT) -> int:
    """Build and start the installed release again with each base in
    `bases` ({build service: {FROM ref: digest}}) moved, every other
    tracked base at its approved digest, through the full deploy path
    (module docstring). `hows` gives the approval of each moved base, by
    the same keys. The caller holds the project lock. Returns the deploy's
    exit code (1 also when the rebuild could not run, or did not build on
    a moved base)."""
    if {s: set(r) for s, r in bases.items()} != {s: set(r) for s, r in hows.items()}:
        raise ValueError("hows must name exactly the moved bases")
    try:
        built_on = rebuild.answers(read_ledger(paths, project), bases)
    except (StateError, ValueError) as e:
        return _failed(paths, project, bases, f"the rebuild could not start: {e}", record=False)
    moved = rebuild.moved_text(bases, hows)
    print(f"Rebuilding {project} on {moved}...")
    log_operation(component, f"Rebuilding the installed release on {moved}", paths,
                  project=project)
    tee = _Tee(sys.stderr)
    with rebuilding_on(built_on), redirect_stderr(tee):
        rc = _deploy_installed(paths, project, component)
    if rc != 0:
        return _failed(paths, project, bases, _what_failed(tee.kept.getvalue(), rc), rc=rc)
    missed: tuple[str, ...] = ()

    def approve(ledger: Ledger) -> Ledger:
        nonlocal missed
        out, missed = rebuild.record_rebuilt(ledger, bases, hows, _now())
        return out
    update_ledger(paths, project, approve)
    if missed:
        return _failed(paths, project, bases, f"the release did not build on "
                       f"{', '.join(missed)} (its build takes it from elsewhere)",
                       record=False)
    log_operation(component, f"Rebuilt the installed release on {moved}", paths,
                  project=project)
    return 0


def _failed(paths: BoxPaths, project: str, bases: Mapping[str, Mapping[str, str]],
            why: str, *, record: bool = True, rc: int = 1) -> int:
    if record:
        update_ledger(paths, project, lambda ledger: rebuild.record_failed(ledger, bases))
    redeploy = redeploy_or_bare(paths, project)
    moved = rebuild.moved_text(bases)
    body = (f"{project} was not rebuilt on {moved}:\n{why}\n"
            f"That digest is not tried again. Once the cause is fixed, `boxmunge {redeploy}` "
            f"rebuilds the installed release on each base's current digest.")
    log_error(COMPONENT, f"Rebuild on {moved} failed: {why}", paths, project=project)
    notify(paths, f"{project}: base image rebuild failed", body, component=COMPONENT,
           project=project, priority=0)
    return rc


def rebuild_moved_bases(paths: BoxPaths, target: UpdateTarget, *,
                        probe: Callable[[str], str] = probe_digest) -> list[str]:
    """Judge the project's tracked bases tonight and rebuild the installed
    release on those that moved. Returns the nightly digest's lines."""
    project = target.name
    try:
        before = read_ledger(paths, project)
        held = pinned_services(paths, project)
    except StateError as e:
        log_error(COMPONENT, f"Bases not judged: {e}", paths, project=project)
        return [f"bases not judged: {e}"]
    planned, steps = plan_bases(before, now=_now(), hours=target.cooldown_hours,
                                held=lambda s: s in held, verified=no_publishers_trusted,
                                probe=probe)
    if not steps:
        return []
    log_operation(COMPONENT, "Bases of " + project + ": " + "; ".join(
        f"{s.service} FROM {s.base} {s.kind.value}" for s in steps), paths, project=project,
        detail={"plan": [{"service": s.service, "base": s.base, "kind": s.kind.value,
                          "digest": s.digest, "detail": s.detail} for s in steps]})
    lines = rebuild.base_lines(steps)
    failed = [s for s in steps if s.kind is StepKind.PROBE_FAILED]
    if failed:
        why = "; ".join(f"{s.service} FROM {s.base}: {s.detail}" for s in failed)
        log_warning(COMPONENT, f"probe_failed, nothing rebuilt: {why}", paths, project=project)
        notify(paths, f"{project}: base image probe failed",
               f"The registry could not say which digest each base of {project} names "
               f"now, so nothing was rebuilt tonight: {why}", component=COMPONENT,
               project=project, priority=0)
        return lines
    if planned != before:
        update_ledger(paths, project, lambda ledger: _unchanged(paths, project, ledger,
                                                                before, planned))
    moves = rebuild.moved_bases(steps)
    lines += list(moves.held)
    if moves.digests:
        moved = rebuild.moved_text(moves.digests, moves.hows)
        rc = rebuild_installed_locked(paths, project, moves.digests, hows=moves.hows)
        lines.append(f"rebuilt on {moved}" if rc == 0 else
                     f"rebuild on {moved} failed; the notice says why")
    return lines


def _unchanged(paths: BoxPaths, project: str, ledger: Ledger, before: Ledger,
               planned: Ledger) -> Ledger:
    if ledger != before:
        raise StateError(f"{paths.supply_chain_ledger(project)} changed while its bases "
                         f"were judged; container-update judges them again next run")
    return planned


def rebuild_after_update(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any], *,
                         until: datetime | None) -> None:
    """Container-update's hook (module docstring): judge and rebuild the
    project's bases after its update, adding the digest's lines to the
    result's notes. Nothing on a dry run (`until` None), after an update
    that did not run to its end, or once the nightly window closed."""
    if until is None or result.get("status") not in _AFTER:
        return
    if _now() >= until:
        log_warning(COMPONENT, "Bases not judged tonight: the nightly window closed", paths,
                    project=target.name)
        return
    try:
        lines = rebuild_moved_bases(paths, target)
    except Exception as e:  # noqa: BLE001 — reported; the next project goes on
        why = f"{type(e).__name__}: {e}"
        log_error(COMPONENT, f"Bases not judged: {why}", paths, project=target.name)
        notify(paths, f"{target.name}: base images not judged",
               f"container-update could not judge or rebuild the bases of {target.name} "
               f"tonight: {why}", component=COMPONENT, project=target.name, priority=0)
        lines = [f"bases not judged: {why}"]
    result.setdefault("notes", []).extend(f"bases: {line}" for line in lines)
