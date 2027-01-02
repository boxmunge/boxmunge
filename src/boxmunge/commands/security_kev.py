# SPDX-License-Identifier: Apache-2.0
"""The KEV catalog step of `boxmunge security scan`: refresh it once per
run, load it, and alert on what the refresh found."""
from __future__ import annotations

from datetime import date, datetime

from boxmunge.cve.alerting import (
    Alert,
    format_kev_sources_disagree_alert,
    format_kev_stale_alert,
    format_kev_waiting_alert,
    format_kev_withdrawn_alert,
    send_alerts,
)
from boxmunge.cve.kev import KevCatalog, load_kev
from boxmunge.cve.kev_corrections import note_told, told, waiting_text
from boxmunge.cve.kev_lock import KevLockError, lists_lock
from boxmunge.cve.kev_refresh import DISAGREES, LAGGING, KevRefresh, refresh_kev
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths


def refresh_kev_and_alert(paths: BoxPaths, now: datetime, *, nightly: bool = True) -> KevCatalog:
    """Refresh the CISA KEV catalog once per run and load it.

    The one catalog is threaded into every project scan so the exploitation
    signal is consistent fleet-wide. Fail-safe: a stale catalog never
    quarantines, and a rejected refresh keeps the previous cache (B-06), but
    either fires ONE priority-1 alert per run naming each source's error. A
    catalog the box may take by itself later (cve.kev_corrections) is told at
    normal priority, once per cause, while the cached one is fresh.
    Entries CISA withdrew (a few, accepted) get a normal-priority notice;
    the refresh recorded them (cve.kev_withdrawals), so a quarantine held
    for one is kept, not lifted (kev_withdrawal). An earlier source passed
    over because it lags the cache (sources disagree) gets a notice when a
    later source was cached (priority 1 once that overrides the first
    source, kev_refresh.KEV_OVERRIDE_RUNS), and the priority-1 alert when
    none was.

    ``nightly`` False (the KEV watch) sends only the withdrawal notice
    (one-shot: only the run that caches the catalog sees it). The
    disagreement notice (it would repeat every tick) and the degraded-catalog
    alert stay with the nightly scan, and the watch does not count
    passed-over runs. It logs a disagreement instead. The `kev-watch` health check
    shows a stale source during the day.
    """
    refresh = refresh_kev(paths, nightly=nightly)
    kev = load_kev(paths)
    if refresh.withdrawn:
        _send(paths, format_kev_withdrawn_alert(refresh.source, refresh.withdrawn))
    if refresh.updated and refresh.disagreements and not nightly:
        log_warning("cve-scan", "KEV sources disagree (notice left to the nightly scan): "
                    + "; ".join(f.line() for f in refresh.disagreements), paths, project=None)
    elif refresh.updated and refresh.disagreements:
        _send(paths, format_kev_sources_disagree_alert(
            refresh.source, [f.line() for f in refresh.disagreements],
            overridden=[f.source for f in refresh.overridden]))
    if not nightly:
        return kev
    stale_reason = kev.stale_reason(now.date())
    if stale_reason is None and not refresh.needs_alert:
        _tell_waiting(paths, kev, refresh, now.date())
        return kev
    if stale_reason is not None and _all_lagging(refresh):
        stale_reason += ("; every source answered this run, but with a catalog "
                         "older than the cached one"
                         + (" (or older and missing some of its CVEs)"
                            if refresh.disagreements else ""))
    tried = _tried(refresh)
    log_warning(
        "cve-scan",
        "CISA KEV catalog degraded — exploitation-based quarantine at risk ("
        + (stale_reason or "refresh failed") + ")",
        paths, project=None,
        detail={"kev_source": kev.source, "stale_reason": stale_reason, "tried": tried},
    )
    alert = format_kev_stale_alert(kev, stale_reason=stale_reason, tried=tried)
    if refresh.waiting and len(refresh.waiting) == len(refresh.failures):
        # Every source answered: egress works.
        alert = format_kev_stale_alert(
            kev, stale_reason=stale_reason, tried=tried,
            advice="The sources answer, so the way to them works. If this lasts, check what "
                   "they serve (kev.sources in boxmunge.yml sets them).")
    _send(paths, alert)
    return kev


def _tell_waiting(paths: BoxPaths, kev: KevCatalog, refresh: KevRefresh,
                  today: date) -> None:
    """Tell the owner about each wait not told yet, also when another source
    answered; recorded once delivered."""
    waits = [(f.source, f.waiting) for f in refresh.waiting if f.waiting]
    new = [(source, w) for source, w in waits if w.cause not in told(paths, source, today)]
    if new:
        lines = [f"{source}: {waiting_text(w.why, w.cause, w.settles, source, stale=False)}."
                 for source, w in new]
        if not _send(paths, format_kev_waiting_alert(kev, lines)):
            waits = [w for w in waits if w not in new]
    if not waits:
        return
    try:
        with lists_lock(paths):
            for source, w in waits:
                note_told(paths, source, w.cause, today)
    except KevLockError as e:
        log_warning("cve-scan", f"KEV wait told but not noted, so it is told again: {e}",
                    paths, project=None)


def _all_lagging(refresh: KevRefresh) -> bool:
    return bool(refresh.failures) and all(
        f.kind in (LAGGING, DISAGREES) for f in refresh.failures)


def _tried(refresh: KevRefresh) -> list[str]:
    tried = [f.line() for f in refresh.failures]
    if refresh.source is not None:
        tried.append(f"{refresh.source}: answered")
    return tried


def _send(paths: BoxPaths, alert: Alert) -> bool:
    """Whether the alert was delivered."""
    try:
        return send_alerts((alert,), paths) > 0
    except Exception as e:  # noqa: BLE001 — alerting must never block scan
        log_warning("cve-scan", f"KEV alert emission failed: {e}", paths, project=None)
        return False
