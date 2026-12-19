# SPDX-License-Identifier: Apache-2.0
"""Per-project alert formatters for CVE policy state transitions.

One alert per project per kind of transition, never one per finding
(audit B-14): a project's first scan, or an image rebuild, can surface
dozens of findings at once, and a storm of pushes trains operators to
ignore the channel that carries quarantine alerts.

Pure functions: take in-memory values, return ``Alert`` instances. No I/O,
no logging. Fleet-level formatters (KEV, scan failure)
live in ``_alerting_fleet``; consumers import from ``boxmunge.cve.alerting``.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from typing import TYPE_CHECKING

from boxmunge.compose_images import describe_image
from boxmunge.cve._alerting_types import Alert, Hit
from boxmunge.cve.policy import Disposition, FindingDisposition
from boxmunge.cve.policy_types import BALANCED_KEV_ONLY_SINCE, STRICT_ALERTS_ONLY_SINCE, Posture
from boxmunge.supply_chain.timestamps import to_z

if TYPE_CHECKING:
    from boxmunge.supply_chain.notes import CooldownNote

# Lines listed in an aggregated alert body before "... and N more".
_MAX_LISTED = 10
# Findings named in the informational digest.
_DIGEST_TOP = 5

def _ordered(hits: Sequence[Hit]) -> list[Hit]:
    """Most severe first, then by CVE id, for stable titles and bodies."""
    return sorted(hits, key=lambda h: (-h.disposition.effective_severity.rank,
                                       h.disposition.finding.cve_id,
                                       h.disposition.finding.package))


def _sev(fd: FindingDisposition) -> str:
    base, eff = fd.base_severity.value, fd.effective_severity.value
    if fd.hardening_penalty > 0 and base != eff:
        return f"{base} → effective {eff} via penalty +{fd.hardening_penalty}"
    return eff


def _lines(hit: Hit) -> list[str]:
    """The finding, naming its image as an operator reads it; a built
    image's raw reference follows on its own line, where it can be copied."""
    fd = hit.disposition
    kev = f", known exploited ({fd.exploited_label})" if fd.exploited_by else ""
    image = describe_image(hit.image_ref)
    lines = [f"- {fd.finding.cve_id} ({_sev(fd)}{kev}) in "
             f"{fd.finding.package or '?'} — {image}"]
    if image != hit.image_ref:
        lines.append(f"  image: {hit.image_ref}")
    return lines


def _listing(hits: Sequence[Hit], limit: int = _MAX_LISTED) -> list[str]:
    lines = [line for h in hits[:limit] for line in _lines(h)]
    if len(hits) > limit:
        lines.append(f"... and {len(hits) - limit} more")
    return lines


def _more(n: int) -> str:
    return f" (+{n} more)" if n else ""


def _cve_count(hits: Sequence[Hit]) -> int:
    return len({h.disposition.finding.cve_id for h in hits})


def _cooldown_lines(project: str, cooldown: Sequence[CooldownNote]) -> list[str]:
    """Each newer image the cooldown holds, then the one two-step way to
    start them all (skip-cooldown without a service takes every one)."""
    def when(note: CooldownNote) -> str:
        verb = "cleared its cooldown at" if note.cleared else "in cooldown until"
        return f"- {note.service}: {note.digest[:19]}, {verb} {to_z(note.clears_at)}"
    return [
        "Newer images the cooldown holds (container-update applies nothing to a "
        "quarantined project, so they wait for the operator either way):",
        *(when(note) for note in cooldown),
        "Starting them before their cooldown clears sets the cooldown aside, a deliberate "
        "override kept for the supervisor account: sudo boxmunge-server supply-chain "
        f"skip-cooldown {project} --reason '...', then boxmunge security resume {project} "
        f"(it rescans, and lifts the quarantine only if the new images clear it).",
    ]


def format_quarantine_alert(project: str, hits: Sequence[Hit],
                            cooldown: Sequence[CooldownNote] = ()) -> Alert:
    """The project was quarantined. Priority 1. Names the worst finding,
    and each newer image the cooldown holds (supply_chain.notes)."""
    hits = _ordered(hits)
    head = hits[0].disposition
    cve = head.finding.cve_id
    if head.kev_override:
        why = f"actively exploited — {head.exploited_label}"
    elif head.finding.fix_available and not head.exploited_by:
        why = f"{head.effective_severity.value}, fix not deployed"
    else:
        why = head.effective_severity.value
    title = (f"[boxmunge:{project}] QUARANTINED — {cve} ({why})"
             f"{_more(_cve_count(hits) - 1)}")
    body = "\n".join([
        f"Project: {project}",
        "Quarantine-level findings:",
        *_listing(hits),
        "",
        head.explanation,
        "",
        "Service stopped, maintenance page active.",
        "",
        "To recover: deploy a fixed release (its images are scanned first; the",
        "quarantine lifts once it is live), or once the CVE is fixed upstream or",
        f"suppressed: boxmunge security resume {project}",
        *(["", *_cooldown_lines(project, cooldown)] if cooldown else []),
    ])
    return Alert(kind="quarantine", title=title, body=body, priority=1)


def format_still_running_alert(project: str, hits: Sequence[Hit]) -> Alert:
    """Quarantine-level findings on a project that opted out. Priority 1."""
    hits = _ordered(hits)
    head = hits[0].disposition
    title = (f"[boxmunge:{project}] [STILL RUNNING — quarantine disabled by config] "
             f"{head.finding.cve_id} ({head.effective_severity.value})"
             f"{_more(_cve_count(hits) - 1)}")
    body = "\n".join([
        f"Project: {project} — QUARANTINE DISABLED BY CONFIG",
        "Findings that would otherwise quarantine:",
        *_listing(hits),
        "",
        head.explanation,
        "",
        "Project is still running because dangerously_disable_quarantine is true.",
        "Read-only rootfs is the only remaining post-exploit defense.",
        "",
        "To remove the exemption: drop dangerously_disable_quarantine from the",
        "manifest's security: block. To suppress a reviewed CVE:",
        f"  boxmunge security suppress {head.finding.cve_id} --project {project} \\",
        "      --until <date> --reason <text>",
    ])
    return Alert(kind="still_running", title=title, body=body, priority=1)


def format_kev_fix_pending_alert(project: str, hits: Sequence[Hit]) -> Alert:
    """An actively exploited CVE with a fix the image is not running, on a
    posture that does not quarantine it (relaxed). Priority 1, every scan."""
    hits = _ordered(hits)
    head = hits[0].disposition
    title = (f"[boxmunge:{project}] ACTIVELY EXPLOITED — {head.finding.cve_id} "
             f"fix available but not running ({head.exploited_label}){_more(_cve_count(hits) - 1)}")
    body = "\n".join([
        f"Project: {project} — still running",
        *_listing(hits),
        "",
        head.explanation,
        "",
        "Rebuild the image (pull the fixed base image or package) and",
        "redeploy. This alert repeats on every scan until the fix is running.",
    ])
    return Alert(kind="kev_fix_pending", title=title, body=body, priority=1)


def format_exploited_listed_alert(project: str, hits: Sequence[Hit]) -> Alert:
    """A CVE only a weaker list (VulnCheck) names as exploited, on a project
    that stays up. Urgent (priority 1, never the digest), sent when the
    finding is new, gains a listing source or changes disposition."""
    hits = _ordered(hits)
    head = hits[0].disposition
    title = (f"[boxmunge:{project}] KNOWN EXPLOITED — {head.finding.cve_id} "
             f"({head.exploited_label}), still running{_more(_cve_count(hits) - 1)}")
    body = "\n".join([
        f"Project: {project} — still running",
        *_listing(hits),
        "",
        head.explanation,
        "",
        "Only VulnCheck lists it as exploited, so this posture does not take the",
        "project down for it. Patch or rebuild when a fix is available. This alert",
        "is not repeated while nothing changes; once reviewed, a suppression",
        "records that:",
        f"  boxmunge security suppress {head.finding.cve_id} --project {project} \\",
        "      --until <date> --reason <text>",
    ])
    return Alert(kind="exploited_listed", title=title, body=body, priority=1)


def format_kev_at_risk_alert(project: str, hits: Sequence[Hit]) -> Alert:
    """An actively exploited CVE on a project that opted out of quarantine.
    Priority 1, every scan, naming the CVE and the opt-out."""
    hits = _ordered(hits)
    head = hits[0].disposition
    title = (f"[boxmunge:{project}] [STILL RUNNING — quarantine disabled by config] "
             f"ACTIVELY EXPLOITED {head.finding.cve_id} ({head.exploited_label})"
             f"{_more(_cve_count(hits) - 1)}")
    body = "\n".join([
        f"Project: {project} — dangerously_disable_quarantine: true",
        *_listing(hits),
        "",
        head.explanation,
        "",
        "To let boxmunge quarantine it: drop dangerously_disable_quarantine",
        "from the manifest's security: block and redeploy. This alert repeats",
        "on every scan while the finding is live.",
    ])
    return Alert(kind="kev_at_risk", title=title, body=body, priority=1)


def format_fixable_alert(project: str, hits: Sequence[Hit]) -> Alert:
    """Findings over the posture's gate whose fix the image is not running —
    including a balanced finding that was awaiting a fix when the fix lands.
    Not quarantined (the fix is the remedy), never silent. Priority 0."""
    hits = _ordered(hits)
    n = len(hits)
    title = (f"[boxmunge:{project}] {n} fixable CVE finding{'s' if n != 1 else ''} "
             f"over the posture's gate — rebuild to apply the fix")
    body = "\n".join([
        f"Project: {project}",
        "A fix exists for each of these, but the running image predates it:",
        *_listing(hits),
        "",
        "boxmunge does not rebuild images on its own. A `build:` service is",
        "rebuilt on its base image's current digest by its next stage and",
        f"promote, or prod-deploy (`prod-deploy {project} --redeploy` when",
        "nothing new was uploaded). Otherwise bump the image tag or digest (a",
        "FROM pinned by digest is never refreshed), or, for a package your",
        "Dockerfile installs, set compose `build: {no_cache: true}`, then",
        "redeploy. See CVE_POLICY.md, \"Base images and the build cache\" and",
        "\"Shipping a fix the upstream image does not have yet\".",
    ])
    return Alert(kind="fix_available", title=title, body=body, priority=0,
                 project=project, hits=tuple(hits))


def format_fix_deadline_alert(
    project: str, deadlines: Sequence[tuple[Hit, date]], grace_days: int, *,
    dangerously: bool,
) -> Alert:
    """Strict's warning, sent once per finding, that a fix still not deployed
    quarantines the site on its deadline (cve.fix_grace). Priority 0, sent
    on its own (never the digest): there is still time to act."""
    ordered = sorted(deadlines, key=lambda hd: (hd[1], hd[0].disposition.finding.cve_id,
                                                hd[0].disposition.finding.package))
    first_hit, first_day = ordered[0]
    head = first_hit.disposition.finding
    then = ("it runs at risk (quarantine disabled by config)" if dangerously
            else "the site is quarantined")
    title = (f"[boxmunge:{project}] Fix deadline {first_day.isoformat()} — {head.cve_id} "
             f"in {head.package or '?'}: deploy the fix or {then}"
             f"{_more(len(ordered) - 1)}")
    lines = [f"Project: {project} — still running."]
    for hit, day in ordered[:_MAX_LISTED]:
        lines += _lines(hit)
        lines.append(f"  fixed in {hit.disposition.finding.fixed_version}; "
                     f"deadline {day.isoformat()}")
    if len(ordered) > _MAX_LISTED:
        lines.append(f"... and {len(ordered) - _MAX_LISTED} more")
    lines += [
        "",
        f"Deploy the fix (rebuild/bump the image) before {first_day.isoformat()} or {then}.",
        f"Strict gives an available fix {grace_days} days to be deployed.",
        "A `build:` service is rebuilt on its base image's current digest by its",
        f"next stage and promote, or `prod-deploy {project} --redeploy`. Otherwise",
        "bump the image tag or digest, then redeploy. A reviewed CVE can be",
        "suppressed instead:",
        f"  boxmunge security suppress {head.cve_id} --project {project} \\",
        "      --until <date> --reason <text>",
    ]
    return Alert(kind="fix_deadline", title=title, body="\n".join(lines), priority=0)


def format_awaiting_fix_alert(project: str, hits: Sequence[Hit]) -> Alert:
    """Findings at balanced's alert-only gate: no fix yet, not known to be
    exploited. The site stays up. Alerted once per finding; priority 0, since
    nothing needs doing tonight."""
    hits = _ordered(hits)
    n = len(hits)
    title = (f"[boxmunge:{project}] {n} CVE finding{'s' if n != 1 else ''} with no "
             f"fix yet — site stays up, nothing to do now")
    body = "\n".join([
        f"Project: {project} — still running.",
        *_listing(hits),
        "",
        hits[0].disposition.explanation,
        "",
        "You will not be alerted again for these until that changes.",
        f"Details: boxmunge security {project}",
    ])
    return Alert(kind="awaiting_fix", title=title, body=body, priority=0,
                 project=project, hits=tuple(hits))


def format_hardening_upcoming_alert(project: str, hits: Sequence[Hit]) -> Alert:
    """Findings that meet the posture's gate from 0.12 but not now. Warned once
    per finding; nothing is acted on. Priority 0."""
    hits = _ordered(hits)
    n = len(hits)
    title = (f"[boxmunge:{project}] {n} CVE finding{'s' if n != 1 else ''} "
             f"meet{'s' if n == 1 else ''} the gate under the 0.12 hardening rule "
             f"(warning only)")
    body = "\n".join([
        f"Project: {project} — still running; nothing is quarantined for this in 0.11.",
        *_listing(hits),
        "",
        hits[0].disposition.explanation,
        "",
        f"Details: boxmunge security {project}",
    ])
    return Alert(kind="hardening_upcoming", title=title, body=body, priority=0,
                 project=project, hits=tuple(hits))


def format_new_findings_alert(project: str, hits: Sequence[Hit]) -> Alert:
    """Digest of findings first seen this scan that do not quarantine. Priority 0."""
    hits = _ordered(hits)
    n = len(hits)
    title = (f"[boxmunge:{project}] {n} new CVE finding{'s' if n != 1 else ''} "
             f"(informational)")
    lines = [f"Project: {project}",
             f"{n} new finding{'s' if n != 1 else ''} below the quarantine gate. "
             f"Top {min(n, _DIGEST_TOP)}:"]
    for hit in hits[:_DIGEST_TOP]:
        lines += _lines(hit)
        lines.append(f"    {hit.disposition.explanation}")
    lines += ["", f"All findings: boxmunge security {project}"]
    return Alert(kind="informational", title=title, body="\n".join(lines), priority=0,
                 project=project, hits=tuple(hits))


# Posture → (release, what changed) for a quarantine an earlier rule took
# that the posture now only alerts on (AWAITING_FIX).
_ALERT_ONLY_SINCE = {
    Posture.BALANCED: (BALANCED_KEV_ONLY_SINCE,
                       "balanced quarantines only on actively exploited (CISA KEV) findings"),
    Posture.STRICT: (STRICT_ALERTS_ONLY_SINCE,
                     "strict no longer takes a site down for an unexploited finding with "
                     "no fix; it alerts instead"),
}


def lift_reason(cve_id: str, hits: Sequence[Hit], posture: Posture) -> str:
    """Why the quarantine ``cve_id`` took no longer holds under ``posture``,
    from this scan's hits for it (any package)."""
    if not hits:
        return f"{cve_id} is no longer found in the project's images."
    fd = _ordered(hits)[0].disposition
    if fd.disposition is Disposition.AWAITING_FIX:
        since, rule = _ALERT_ONLY_SINCE[posture]
        return (f"The posture rules changed in boxmunge {since}: {rule}, and "
                f"{cve_id} is not on the KEV catalog. {fd.explanation}")
    if fd.disposition is Disposition.SUPPRESSED:
        return f"{cve_id} is suppressed. {fd.explanation}"
    return f"{cve_id} no longer quarantines. {fd.explanation}"


def format_quarantine_lifted_alert(
    project: str, cve_id: str, reason: str, *,
    held: str | None, smoke: tuple[bool, str] | None,
) -> Alert:
    """A scan found nothing quarantine-level and lifted the quarantine.
    Sent once (the record is gone after); priority 1 only when the smoke
    test failed after the restart. ``held``: why the lift left the project
    down (quarantine_lift.start_hold)."""
    if held is not None:
        state, tail = "quarantine lifted, still down", [f"It stays down: {held}."]
    elif smoke is not None and not smoke[0]:
        state, tail = ("back up, smoke test FAILED", [f"Smoke test: {smoke[1]}"])
    else:
        state, tail = "back online", ["Smoke test: OK"]
    title = f"[boxmunge:{project}] Quarantine lifted — {state} ({cve_id})"
    body = "\n".join([
        f"Project: {project}",
        f"Quarantined for {cve_id}; this scan found nothing quarantine-level in any",
        "image the project starts, so the quarantine was lifted automatically.",
        "",
        reason,
        "",
        *tail,
        f"Details: boxmunge security {project}",
    ])
    failed = smoke is not None and not smoke[0]
    return Alert(kind="quarantine_lifted", title=title, body=body, priority=1 if failed else 0)


def format_kev_withdrawal_hold_alert(project: str, cve_id: str, source: str) -> Alert:
    """This scan would have lifted the quarantine because a KEV refresh
    withdrew its CVE. One source can do that, so the lift waits for the
    operator. Priority 1: the site stays down until then."""
    return Alert(
        kind="kev_withdrawal_held",
        title=f"[boxmunge:{project}] Quarantine kept — KEV withdrew {cve_id}",
        body="\n".join([
            f"Project: {project}",
            f"Quarantined for {cve_id}. The KEV catalog from {source} no longer",
            "lists it, so nothing else keeps the project quarantined. The images",
            "still contain it, and a single source can drop an entry, so scans and",
            "deploys keep the quarantine. Check CISA's KEV page; if the withdrawal",
            "is real, accept it with:",
            f"  boxmunge security resume {project}",
            f"Details: boxmunge security {project}",
        ]),
        priority=1,
    )
