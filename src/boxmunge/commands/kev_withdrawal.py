# SPDX-License-Identifier: Apache-2.0
"""Hold a quarantine while its images contain a CVE a KEV refresh withdrew.

Under balanced, a quarantine stands only on KEV-listed CVEs. If a catalog
drops one the images still contain, the next clean scan, or a deploy that
still ships it, would lift the quarantine. That holds whether it is the
CVE the quarantine was recorded for or another one in the same images: fix
A, and B (withdrawn by one source, maybe still exploited) would go live. A
single source can drop an entry (cve.kev_corrections says which drops a
refresh accepts), so that lift waits for the operator.

The refresh records each withdrawal (cve.kev_withdrawals) before it caches
the catalog, so the hold applies in every later run, including one that
did not scan this project or whose scan of it was incomplete. It lasts
until `security resume` accepts the withdrawal for this project (recorded,
so it is not held for it again) or the catalog lists the CVE again.

The hold applies only to withdrawn CVEs the images still contain: a scan or
release without them is a fix. One priority-1 alert per withdrawal names
the project, the CVE and the source; the quarantine record remembers which
were delivered (quarantine.KEV_WITHDRAWAL_HOLD), so one that did not go out
is sent again by the next scan.

Every route that lifts a quarantine also asks here, just before it does,
whether a list names a found CVE that none named when the scan judged it:
the scan's own lift (nightly, watch, rescan), `security resume`, the deploy
gate and the lift that ends its deploy, and the lift after an urgent
autofix. The deploy guard asks the same of every release.
"""
from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone

from boxmunge.cve.alerting import format_kev_withdrawal_hold_alert, send_alerts
from boxmunge.cve.exploited import ExploitedSource, is_full_kev, load_exploited
from boxmunge.cve.kev import load_kev
from boxmunge.cve.kev_lock import KevLockError, lists_lock
from boxmunge.cve.kev_withdrawals import KevWithdrawalsError, Withdrawal, load_withdrawals
from boxmunge.cve.policy import ProjectDecision
from boxmunge.cve.policy_types import listing_label
from boxmunge.cve.quarantine import (
    KEV_WITHDRAWAL_HOLD, hold_for_kev_withdrawal, read_quarantine_state,
)
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError


def held_withdrawals(
    paths: BoxPaths, project: str, decisions: Sequence[ProjectDecision],
) -> dict[str, Withdrawal]:
    """The withdrawn CVEs ``decisions`` still find that ``project`` has not
    accepted. Raises KevWithdrawalsError."""
    found = {f.finding.cve_id for d in decisions for f in d.findings}
    return {cve: w for cve, w in sorted(load_withdrawals(paths).items())
            if cve in found and project not in w.accepted}


def _resume(project: str) -> str:
    return f"`boxmunge security resume {project}` accepts the withdrawal"


def _named(held: dict[str, Withdrawal]) -> str:
    return ", ".join(f"{cve} (catalog from {w.source})" for cve, w in held.items())


class ListsUnreadable(Exception):
    """What the known-exploited lists say now cannot be read."""


def _listed_now(paths: BoxPaths, decisions: Sequence[ProjectDecision], *,
                accept_unreadable: bool) -> dict[str, frozenset[ExploitedSource]]:
    """{found CVE a list names now and none did when it was judged: the
    lists}. A refresh during a scan can list one again and drop its
    withdrawal record, so a lift must not rest on the lists the scan began
    with. The caller holds lists_lock."""
    kev = load_kev(paths)
    if kev.unreadable is not None and not accept_unreadable:
        raise ListsUnreadable(f"the CISA KEV catalog cannot be read: {kev.unreadable}")
    now = load_exploited(paths, datetime.now(timezone.utc).date(), cisa=kev)
    judged: dict[str, frozenset[ExploitedSource]] = {}
    for f in (f for d in decisions for f in d.findings):
        judged[f.finding.cve_id] = judged.get(f.finding.cve_id, frozenset()) | f.exploited_by
    return {cve: lists for cve, before in sorted(judged.items())
            if (lists := now.lookup(cve)) and (
                not before or (is_full_kev(lists) and not is_full_kev(before)))}


@contextmanager
def _lists(paths: BoxPaths) -> Iterator[None]:
    try:
        with lists_lock(paths):
            yield
    except (KevLockError, StateError, OSError) as e:
        raise ListsUnreadable(str(e)) from e


def listed_since(paths: BoxPaths, decisions: Sequence[ProjectDecision], *,
                 accept_unreadable: bool = False,
                 ) -> dict[str, frozenset[ExploitedSource]]:
    """{found CVE listed since ``decisions`` were judged: the lists that name
    it}. ``accept_unreadable``: the judgement already went without a readable
    CISA catalog, as the operator accepted. Raises ListsUnreadable."""
    with _lists(paths):
        return _listed_now(paths, decisions, accept_unreadable=accept_unreadable)


def since_text(listed: dict[str, frozenset[ExploitedSource]]) -> str:
    return "listed as known-exploited after the scan began: " + ", ".join(
        f"{cve} ({listing_label(lists)})" for cve, lists in listed.items())


def withdrawal_hold(
    paths: BoxPaths, project: str, decisions: Sequence[ProjectDecision], *,
    accept_unreadable: bool = False,
) -> str | None:
    """Why the quarantine that ``decisions`` (a clear scan) would lift is
    kept, or None: judged against the lists and withdrawals as they are now.
    Alerts once per withdrawal: sent first, recorded once delivered. Raises
    QuarantineError when the record cannot be read or written."""
    try:
        with _lists(paths):
            listed = _listed_now(paths, decisions, accept_unreadable=accept_unreadable)
            held = held_withdrawals(paths, project, decisions)
    except ListsUnreadable as e:
        return f"quarantine kept: what is known-exploited now cannot be read: {e}"
    except KevWithdrawalsError as e:
        return f"quarantine kept: {e}; repair or remove it as root"
    if listed:
        return f"quarantine kept: {since_text(listed)}; the next scan judges it again"
    if not held:
        return None
    announced = dict((read_quarantine_state(project, paths) or {}).get(KEV_WITHDRAWAL_HOLD) or {})
    new = {cve: w for cve, w in held.items() if announced.get(cve) != w.at}
    delivered = {cve: w.at for cve, w in new.items() if _alert(paths, project, cve, w.source)}
    if delivered:
        hold_for_kev_withdrawal(project, paths, {**announced, **delivered})
    return (f"quarantine kept: a KEV catalog no longer lists {_named(held)}, still in the images; "
            f"{_resume(project)}")


def gate_hold(
    paths: BoxPaths, project: str, decisions: Sequence[ProjectDecision], *,
    accept_unreadable: bool = False,
) -> list[str] | None:
    """Why a release that clears ``project``'s quarantine must not lift it,
    as refusal lines, or None."""
    try:
        with _lists(paths):
            listed = _listed_now(paths, decisions, accept_unreadable=accept_unreadable)
            held = held_withdrawals(paths, project, decisions)
    except ListsUnreadable as e:
        return [f"What is known-exploited now cannot be read: {e}. The quarantine stays in "
                f"place and nothing was started. Deploy again once the cause is fixed."]
    except KevWithdrawalsError as e:
        return [f"{e}. Repair or remove it as root, then deploy again."]
    if listed:
        return [f"Found in this release and {since_text(listed)}. The quarantine stays in "
                f"place and nothing was started. Deploy again to have it judged by the "
                f"lists as they are now."]
    if not held:
        return None
    return [f"This release still contains {_named(held)}, which a KEV catalog no "
            f"longer lists. A single source can withdraw an entry, so the quarantine stays "
            f"until the operator accepts it: {_resume(project)}. Or ship a release without "
            f"{', '.join(held)}. Nothing was started."]


def _alert(paths: BoxPaths, project: str, cve: str, source: str) -> bool:
    """Whether the alert was delivered (notify logs every non-delivery)."""
    try:
        return send_alerts((format_kev_withdrawal_hold_alert(project, cve, source),), paths) > 0
    except Exception as e:  # noqa: BLE001 — alerting must never block scan
        log_warning("cve-scan", f"KEV withdrawal hold alert failed for {project}: {e}",
                    paths, project=project, detail={"error": str(e)})
        return False
