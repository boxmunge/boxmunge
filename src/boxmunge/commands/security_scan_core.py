# SPDX-License-Identifier: Apache-2.0
"""Per-project CVE scan body — evaluate each image, persist, act.

Runs under the per-project lock. Inputs (manifest meta, image
identification, suppressions) come from security_scan_inputs.py; fleet
orchestration (exit codes, lock-skip handling) lives in
security_actions.py.
"""
from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import NamedTuple
from datetime import date, datetime, timezone

from boxmunge.commands.autofix_urgent_scan import NOTHING_URGENT, prepare_urgent
from boxmunge.commands.security_scan_build_only import (
    build_only_alert, build_only_targets, prior_alerted,
)
from boxmunge.commands.security_scan_evaluate import evaluate, foresee
from boxmunge.commands.security_scan_relevance import check_declared_runtimes
from boxmunge.commands.security_scan_inputs import (
    ProjectHardening, ProjectMeta, ScanTarget, hardening_profile, identify,
    load_all_suppressions, load_prior_decisions, load_project_meta, load_user_model,
    scanned_plugins,
)
from boxmunge.commands.security_enforce import (
    Enforcement,
    announce_quarantine,
    clears_quarantine,
    enforce,
    headline_of,
    quarantine_listing,
    raise_enforcement_error,
)
from boxmunge.compose_images import image_phrase
from boxmunge.cve.alerting import Alert, emit_scan_alerts, expired_between
from boxmunge.cve.exploited import ExploitedSource, load_exploited
from boxmunge.cve.kev import KevCatalog, load_kev
from boxmunge.cve.policy import FindingDisposition, Posture, ProjectDecision
from boxmunge.cve.scan_state import (
    BASIS_CONTAINERS,
    ScanStateWriteError,
    write_scan_state,
)
from boxmunge.cve.suppression_impact import Expiry, Foreseen
from boxmunge.cve.suppressions import Suppression
from boxmunge.cve.scanner import (
    _DEFAULT_TIMEOUT,
    ScanResult,
    ScannerError,
    TrivyNotInstalledError,
    scan_image,
)
from boxmunge.fileutil import project_lock
from boxmunge.state import StateError
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths


# Per-project aggregate scan budget: Trivy's per-image timeout
# (cve.scanner._DEFAULT_TIMEOUT, 300s) bounds one scan, this bounds the sum
# over one project's images, so N hung images cannot starve every project
# after it of the unit's TimeoutStartSec. The unit timeouts
# (boxmunge-cve-scan.service 60m, boxmunge-maintenance.service 5h for scan
# plus update) are the outer cap.
_PROJECT_BUDGET_SECONDS = 600


@dataclass(frozen=True)
class ProjectScan:
    """Everything one project scan learned.

    ``failed_images`` errored in Trivy, ``skipped_images`` were cut by the
    per-project budget, and ``unidentified`` maps each service whose image
    could not be identified to why. Any of the three means the scan is
    incomplete: the decisions cover only part of what the project runs.

    ``basis`` says what was scanned: the images of the project's containers,
    or, while the platform has it stopped (``stopped_reason``), the images
    `compose up` would start.
    """

    project: str
    posture: str
    dangerously: bool
    decisions: tuple[ProjectDecision, ...]
    warnings: tuple[str, ...]
    failed_images: tuple[str, ...] = ()
    skipped_images: tuple[str, ...] = ()
    unidentified: tuple[tuple[str, str], ...] = ()
    basis: str = BASIS_CONTAINERS
    stopped_reason: str | None = None
    headline: tuple[ProjectDecision, FindingDisposition] | None = None
    # Suppressions (either scope) that expired since the last scan, and those
    # in their warning window with what their expiry will do. The fleet run
    # alerts them after its enforcement, host scope once per run (B-14).
    expired: tuple[Suppression, ...] = ()
    expiring: tuple[Foreseen, ...] = ()
    # Set when the scan ran and was acted on but its result could not be
    # written (ScanStateWriteError); the fleet run fails and alerts on it.
    record_error: str | None = None
    # The CVE whose quarantine this scan lifted, or why a quarantine it
    # cleared was kept (security_enforce).
    lifted: str | None = None
    kept: str | None = None
    # What the QUARANTINED alert the fleet run sends adds about autofix
    # (autofix_urgent_scan.UrgentPlan.quarantine_note).
    autofix_note: str | None = None
    # Scanned images only a build stage uses; their findings alert and never
    # block (plugins: security_scan_inputs.ImageInventory.build_only;
    # projects: security_scan_build_only, never in ``decisions``).
    build_only_images: tuple[str, ...] = ()

    @property
    def unidentified_services(self) -> tuple[str, ...]:
        return tuple(svc for svc, _ in self.unidentified)

    @property
    def complete(self) -> bool:
        return not (
            self.failed_images or self.skipped_images or self.unidentified_services
        )

    def incomplete_reasons(self) -> list[str]:
        """One human line per unscanned image or service."""
        return _unscanned(self.failed_images, self.skipped_images,
                          dict(self.unidentified))


def _unscanned(
    failed=(), skipped=(), unidentified: dict[str, str] | None = None,
) -> list[str]:
    """One human line per image or service a scan did not cover."""
    out = [f"{image_phrase(ref)}: scan failed" for ref in failed]
    out += [f"{image_phrase(ref)}: skipped (scan budget exhausted)" for ref in skipped]
    out += [f"service {svc!r}: {why}" for svc, why in (unidentified or {}).items()]
    return out


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ScanClock(NamedTuple):
    """The UTC date and time a scan judges by. A fleet run takes one for all
    its projects, so a run that crosses 00:00 UTC judges every project on
    the same date (suppressions, fix deadlines, warning windows)."""

    today: date
    now: datetime


def scan_clock() -> ScanClock:
    return ScanClock(_today(), _now())


class ScanRecordedError(RuntimeError):
    """The scan recorded its result, then failed (an enforcement error).
    ``expiry`` carries the suppressions it found expired: the record has
    moved past their date, so no later scan finds them again."""

    def __init__(self, message: str, expiry: Expiry | None) -> None:
        super().__init__(message)
        self.expiry = expiry


def _raise_recorded(error: str | None, record_error: str | None,
                    expiry: Expiry | None) -> None:
    try:
        raise_enforcement_error(error, record_error)
    except RuntimeError as e:
        raise ScanRecordedError(str(e), expiry) from None


def scan_one_project(
    paths: BoxPaths, project: str, *,
    audit_only: bool = False,
    kev: KevCatalog | None = None,
    defer_new: bool = False,
    scanned: dict[str, ScanResult] | None = None,
    alerts: list[Alert] | None = None,
    clock: ScanClock | None = None,
) -> ProjectScan:
    """Scan a single project, persist state, take quarantine action.

    Sends no alerts: appends the transition alerts to ``alerts`` (required
    unless ``audit_only``), before any enforcement error is raised, for the
    caller to deliver (the fleet scan digests the low-urgency ones). The
    suppressions found expired are ``ProjectScan.expired``, or, when the
    scan fails after recording its result, ``ScanRecordedError.expiry``:
    the fleet run alerts them after its enforcement.

    ``clock`` is the run's (``scan_clock()`` when None).

    ``ProjectScan.headline`` is the first (decision, finding) pair that
    requires quarantine, or None if nothing quarantines.

    ``audit_only=True`` (the resume re-scan, audit A-3) only evaluates: no
    scan_state write, no alerts, no action.

    When ``defer_new`` is True, an existing quarantine is still re-asserted
    but a NEW quarantine is not taken here: the fleet scan decides it for
    the whole run, through the circuit breaker (security_enforce).

    ``scanned`` shares Trivy results by exact image reference across the
    projects of one fleet run, so an image two projects run is scanned once.

    Concurrency: holds the per-project lock for its full body.

    Raises:
        LockError: when another operation holds the project lock.
        TrivyNotInstalledError: when the Trivy binary is missing.
        RuntimeError: on irrecoverable failures (manifest unreadable, all
            images failed to scan); ScanRecordedError, a RuntimeError, when
            a quarantine action failed after the result was recorded.
    """
    # Direct callers use the cached catalog without a refresh (no network).
    if kev is None:
        kev = load_kev(paths)
    with project_lock(project, paths):
        try:
            return scan_one_project_locked(
                paths, project, audit_only=audit_only, kev=kev, defer_new=defer_new,
                scanned=scanned, alerts=alerts, clock=clock,
            )
        finally:
            # Also when the scan raised: staging is judged by its own images.
            if not audit_only and project not in scanned_plugins(paths):
                from boxmunge.commands.security_staging import judge_staging
                judge_staging(paths, project)


def _scan_targets(
    paths: BoxPaths, project: str, targets: list[ScanTarget],
    scanned: dict[str, ScanResult] | None = None, *, started: float | None = None,
) -> tuple[list[ScanResult], list[str], list[str], list[str]]:
    """Scan each target within the project budget, counted from ``started``
    (a time.monotonic() reading; default now).

    A ref already in ``scanned`` (this fleet run's results) is not scanned
    again; each new result is added. Only results are shared: an image that
    failed, or that the budget skipped, is scanned by the next project that
    runs it, under that project's own budget.

    Returns (results, failed image refs, budget-skipped image refs, warnings).
    """
    results: list[ScanResult] = []
    failed: list[str] = []
    skipped: list[str] = []
    warnings: list[str] = []
    project_start = time.monotonic() if started is None else started
    for target in targets:
        ref = target.image_ref
        if scanned is not None and ref in scanned:
            results.append(scanned[ref])
            continue
        # The systemd unit timeout (60m) is the outer cap — without this
        # inner cap, one slow project could starve every project after it.
        remaining = _PROJECT_BUDGET_SECONDS - (time.monotonic() - project_start)
        if skipped or remaining <= 0:
            skipped.append(ref)
            continue
        # Cap the per-image timeout so one scan can't blow the budget alone.
        per_image_timeout = min(_DEFAULT_TIMEOUT, max(1, int(remaining)))
        try:
            result = scan_image(ref, timeout=per_image_timeout)
        except TrivyNotInstalledError:
            raise
        except ScannerError as e:
            log_warning(
                "cve-scan", f"scan failed for {project} image {ref}: {e}",
                paths, project=project, detail={"image_ref": ref, "error": str(e)},
            )
            failed.append(ref)
            warnings.append(f"{image_phrase(ref)}: scan failed ({e})")
            continue
        results.append(result)
        if scanned is not None:
            scanned[ref] = result
    if skipped:
        elapsed = time.monotonic() - project_start
        log_warning(
            "cve-scan",
            f"project {project} exceeded scan budget after "
            f"{elapsed:.0f}s — skipping remaining {len(skipped)} image(s)",
            paths, project=project,
            detail={"elapsed_s": round(elapsed, 1), "budget_s": _PROJECT_BUDGET_SECONDS,
                    "skipped_images": skipped},
        )
        warnings.append(
            f"project budget exceeded after {elapsed:.0f}s — skipped {len(skipped)} image(s)")
    return results, failed, skipped, warnings


def audit_targets(
    paths: BoxPaths, project: str, *, meta: ProjectMeta, profile: ProjectHardening,
    supps: tuple[Suppression, ...], targets: list[ScanTarget],
    unidentified: dict[str, str], kev: KevCatalog, basis: str,
    known: Mapping[str, ScanResult],
) -> tuple[ProjectScan, dict[str, ScanResult]]:
    """An audit-only scan of exactly ``targets`` under the given policy:
    nothing is written, alerted or enforced. A release not yet deployed is
    judged by its own manifest and compose, with the project's suppressions
    (quarantine_gate). A ref in ``known`` is not scanned again. Returns the
    scan and the results of the images it did scan, by ref."""
    check_declared_runtimes(project, meta.declared_runtimes)
    scanned = dict(known)
    results, failed, skipped, warnings = _scan_targets(paths, project, targets, scanned)
    today = _today()
    decisions = evaluate(paths, project, meta, profile, supps, results,
                         load_exploited(paths, today, cisa=kev), today, now=_now(),
                         complete=True, alerts=None)
    return ProjectScan(
        project=project, posture=meta.posture.value, dangerously=meta.dangerously,
        decisions=tuple(decisions),
        warnings=tuple(_unscanned(unidentified=unidentified) + warnings),
        failed_images=tuple(failed), skipped_images=tuple(skipped),
        unidentified=tuple(unidentified.items()), basis=basis,
        headline=headline_of(decisions),
    ), {ref: r for ref, r in scanned.items() if ref not in known}


def scan_one_project_locked(
    paths: BoxPaths, project: str, *,
    kev: KevCatalog,
    audit_only: bool = False,
    defer_new: bool = False,
    scanned: dict[str, ScanResult] | None = None,
    alerts: list[Alert] | None = None,
    clock: ScanClock | None = None,
) -> ProjectScan:
    """Inner scan body. Caller MUST hold the per-project lock."""
    if alerts is None and not audit_only:
        raise ValueError("scan_one_project needs an `alerts` list unless audit_only")
    if project in scanned_plugins(paths):
        from boxmunge.commands.security_scan_plugins import scan_plugin_locked
        return scan_plugin_locked(paths, project, kev=kev, audit_only=audit_only,
                                  scanned=scanned, alerts=alerts, clock=clock)
    today, now = clock or scan_clock()
    meta = load_project_meta(paths, project)
    dangerously = meta.dangerously
    check_declared_runtimes(project, meta.declared_runtimes)
    profile = hardening_profile(meta, load_user_model(paths, project))
    # Host-scoped suppressions are for reviewed, accepted-risk findings; the
    # relevance gate handles "base-image package the project never invokes".
    supps = load_all_suppressions(paths, project)

    # Load the prior scan_state BEFORE we overwrite it (transition alerts).
    scan_state_path = paths.project_scan_state(project)
    prior_decisions, prior_date = load_prior_decisions(paths, project)

    inventory = identify(paths, project, meta)
    targets, unidentified = inventory.targets, inventory.unidentified
    basis = {"basis": inventory.basis, "stopped_reason": inventory.stopped_reason}
    warnings = _unscanned(unidentified=unidentified) + [
        f"service {svc!r}: not started by `compose up` (inactive profile or "
        f"zero replicas) and has no container — nothing to scan"
        for svc in inventory.not_started
    ]
    if not targets:
        # Persist an empty scan-state so we don't wedge the per-project view.
        # Audit-only (resume re-scan, audit A-3) leaves the prior alone.
        record_error = None
        gone: tuple[Suppression, ...] = ()
        if not audit_only:
            outcome = _enforce(paths, project, meta, None, {}, defer_new=defer_new)
            # Nothing scanned now; the build-only findings alerted stay alerted.
            record_error = _record(
                scan_state_path, decisions=(), judged_on=today,
                unscanned=tuple(_unscanned(unidentified=unidentified)), **basis,
                build_only_alerted=tuple(sorted(prior_alerted(paths, project))),
            )
            gone = expired_between(supps, prior_date, today)
            _raise_recorded(outcome.error, record_error, Expiry(
                project, meta.posture.value, gone, (), failed=True) if gone else None)
        return ProjectScan(
            project=project, posture=meta.posture.value, dangerously=dangerously,
            decisions=(), warnings=tuple(warnings),
            unidentified=tuple(unidentified.items()), record_error=record_error,
            expired=gone, **basis,
        )

    started = time.monotonic()
    results, failed, skipped, scan_warnings = _scan_targets(
        paths, project, targets, scanned)
    warnings.extend(scan_warnings)
    exploited = load_exploited(paths, today, cisa=kev)
    complete = not (failed or skipped or unidentified)
    decisions = evaluate(paths, project, meta, profile, supps, results, exploited, today,
                         now=now, complete=complete, alerts=None if audit_only else alerts)
    expiring = () if audit_only else foresee(
        paths, project, meta, profile, supps, results, exploited, today,
        now=now, complete=complete, current=decisions)

    # Audit-only callers (resume re-scan, audit A-3) are the lift flow
    # itself and never act. Everyone else enforces: an existing quarantine
    # is re-asserted on every scan (B-03) unless this scan cleared it, and a
    # new one fires here unless the fleet run decides it (defer_new), or
    # the site stays up while autofix patches it (autofix_urgent_scan).
    urgent = NOTHING_URGENT if audit_only else prepare_urgent(
        paths, project, meta, decisions, now=now, alerts=alerts)
    headline = urgent.headline(headline_of(decisions))
    outcome = Enforcement()
    if not audit_only:
        cleared = clears_quarantine(
            meta.posture, decisions, complete=complete,
            kev_fresh=ExploitedSource.CISA not in exploited.stale)
        outcome = _enforce(
            paths, project, meta, headline, quarantine_listing(decisions),
            defer_new=defer_new, cleared=tuple(decisions) if cleared else None,
            stale_sources=exploited.stale,
        )

    if failed and not decisions:
        detail = f"; {outcome.error}" if outcome.error else ""
        raise RuntimeError(
            f"All images failed to scan for project {project!r}{detail}"
        )

    # Build-only bases alert and never gate: judged apart, after everything
    # above, in what is left of the budget (security_scan_build_only).
    build_only = _BuildOnly()
    if not audit_only:
        try:
            build_only = _judge_build_only(paths, project, meta, profile, supps, exploited,
                                           today, now, scanned, started, alerts)
        except (StateError, ScannerError) as e:
            # Alert-only: a problem here never stops the scan being recorded.
            log_warning("cve-scan", f"build-only bases of {project} not judged: {e}",
                        paths, project=project, detail={"error": str(e)})
            build_only = _BuildOnly(alerted=tuple(sorted(prior_alerted(paths, project))),
                                    warnings=(f"build-only bases not judged: {e}",))
        warnings.extend(build_only.warnings)

    # A write failure must not discard the scan: enforcement has run, and the
    # alerts below still have to fire; the failure is reported with the result.
    record_error = None
    if not audit_only:
        record_error = _record(
            scan_state_path, decisions=tuple(decisions), judged_on=today,
            unscanned=tuple(_unscanned(failed, skipped, unidentified)), **basis,
            build_only_alerted=build_only.alerted,
        )

    # Transition alerts are best-effort; audit-only callers (resume) must not
    # push alerts.
    expired: tuple[Suppression, ...] = ()
    if not audit_only:
        if outcome.landed:
            announce_quarantine(paths, project, decisions, note=urgent.quarantine_note)
        expired = _collect_transition_alerts(
            paths, project, meta.posture, decisions, prior_decisions, supps, alerts,
            today, prior_date,
        )
        urgent.annotate(alerts)
    _raise_recorded(outcome.error, record_error, Expiry(
        project, meta.posture.value, expired, tuple(decisions), failed=True) if expired else None)

    return ProjectScan(
        project=project,
        posture=meta.posture.value,
        dangerously=dangerously,
        record_error=record_error,
        decisions=tuple(decisions),
        warnings=tuple(warnings),
        failed_images=tuple(failed),
        skipped_images=tuple(skipped),
        unidentified=tuple(unidentified.items()),
        **basis,
        headline=headline,
        expired=expired,
        expiring=expiring,
        lifted=outcome.lifted,
        kept=outcome.kept,
        autofix_note=urgent.quarantine_note,
        build_only_images=build_only.images,
    )


@dataclass(frozen=True)
class _BuildOnly:
    images: tuple[str, ...] = ()
    alerted: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


def _judge_build_only(
    paths: BoxPaths, project: str, meta: ProjectMeta, profile: ProjectHardening,
    supps: tuple[Suppression, ...], exploited, today: date, now: datetime,
    scanned: dict[str, ScanResult] | None, started: float, alerts: list[Alert],
) -> _BuildOnly:
    """Scan the project's build-only bases and alert a new quarantine-level
    finding there. Nothing here reaches the scan's decisions, completeness,
    enforcement or headline: a base it cannot scan is a warning."""
    targets, warnings = build_only_targets(paths, project)
    if not targets:
        return _BuildOnly(warnings=tuple(warnings))
    prior = prior_alerted(paths, project)
    results, failed, skipped, scan_warnings = _scan_targets(
        paths, project, targets, scanned, started=started)
    warnings += [f"build-only base {w}" for w in scan_warnings]
    warnings += [f"build-only base {image_phrase(ref)}: skipped (scan budget exhausted)"
                 for ref in skipped]
    decisions = evaluate(paths, project, meta, profile, supps, results, exploited, today,
                         now=now, complete=True, alerts=None)
    alert, alerted = build_only_alert(project, targets, decisions, prior, [*failed, *skipped])
    if alert is not None:
        alerts.append(alert)
    return _BuildOnly(tuple(t.image_ref for t in targets), alerted, tuple(warnings))


def _record(path, **kwargs) -> str | None:
    """write_scan_state; the error text when the result could not be
    written, so the caller finishes enforcing and alerting first."""
    try:
        write_scan_state(path, **kwargs)
    except ScanStateWriteError as e:
        return str(e)
    return None


def _enforce(
    paths: BoxPaths, project: str, meta: ProjectMeta,
    headline: tuple[ProjectDecision, FindingDisposition] | None,
    exploited_by: Mapping[str, frozenset[ExploitedSource]],
    *, defer_new: bool, cleared: tuple[ProjectDecision, ...] | None = None,
    stale_sources: Mapping[ExploitedSource, str] | None = None,
) -> Enforcement:
    return enforce(
        paths, project, hosts=meta.hosts, compose_files=meta.compose_files,
        policy=meta.policy(), headline=headline, exploited_by=exploited_by,
        defer_new=defer_new, cleared=cleared, stale_sources=stale_sources,
    )


def _collect_transition_alerts(
    paths: BoxPaths, project: str, posture: Posture,
    decisions: list[ProjectDecision],
    prior_decisions: tuple[ProjectDecision, ...],
    supps: tuple[Suppression, ...],
    sink: list[Alert],
    today: date,
    prior_date: date | None,
) -> tuple[Suppression, ...]:
    """Best-effort transition alerts, appended to ``sink`` for the caller to
    deliver; failures never fail the scan. Returns the expired suppressions
    for the fleet run to alert after its enforcement."""
    try:
        transitions = emit_scan_alerts(
            project_name=project,
            posture=posture,
            current=decisions,
            prior=prior_decisions,
            suppressions=supps,
            paths=paths,
            today=today,
            prior_date=prior_date,
        )
    except Exception as e:  # noqa: BLE001 — alerting must never block scan
        log_warning("cve-scan", f"alert emission failed for {project}: {e}",
                    paths, project=project, detail={"error": str(e)})
        return ()
    sink.extend(transitions.alerts)
    return transitions.expired
