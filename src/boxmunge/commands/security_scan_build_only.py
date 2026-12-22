# SPDX-License-Identifier: Apache-2.0
"""A project's build-only bases: scanned, alerted, never gating.

A deploy records, per built service, which of its recorded bases reach
the running image (the deploy state's `runtime_bases`,
supply_chain.release_digests.runtime_bases): the final stage's base and
every image or stage it copies or mounts from. Every other base the
ledger approves for that service is build-only: a builder stage, the
BuildKit frontend. Its files are not in the running image, so its
findings alert, naming the base and package, and never quarantine, gate a
deploy, head a scan or count as "still running at risk". The running
image itself is scanned through its containers, as before.

A project deployed before the record existed, or rolled back to a
release that did not work it out, has none: nothing is build-only and no
base is scanned (the behaviour before 0.13.7). So is a service the record
leaves out, and an image one service builds on at runtime even when
another service only builds with it.

The scan state keeps the findings alerted (`build_only_alerted`), so the
alert fires when one is new, not every night.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence

from boxmunge.commands.security_scan_inputs import ScanTarget
from boxmunge.commands.security_scan_plugins import hit_lines
from boxmunge.cve.alerting import Alert
from boxmunge.cve.policy import Disposition, ProjectDecision
from boxmunge.cve.scan_state import BUILD_ONLY_ALERTED, read_scan_state
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths
from boxmunge.printable_text import one_line
from boxmunge.state import StateError, read_state
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain.release_digests import RUNTIME_BASES

TIER = "build-only"


def _record(state: dict) -> dict[str, set[str]] | None:
    """The deploy's runtime-base record, or None when it has none. Raises
    StateError for one out of shape."""
    record = state.get(RUNTIME_BASES)
    if record is None:
        return None
    if not isinstance(record, dict) or not all(
            isinstance(refs, list) and all(isinstance(r, str) for r in refs)
            for refs in record.values()):
        raise StateError(f"its deploy record's {RUNTIME_BASES} is malformed; redeploy the project")
    return {service: set(refs) for service, refs in record.items()}


def build_only_targets(paths: BoxPaths, project: str) -> tuple[list[ScanTarget], list[str]]:
    """(the build-only bases to scan, as `repository@approved digest`; a
    warning when they cannot be worked out). A base must be approved and
    tracked to have a digest to scan; an image some service runs from is
    never build-only."""
    try:
        record = _record(read_state(paths.project_deploy_state(project)))
        ledger = read_ledger(paths, project) if record is not None else None
    except StateError as e:
        return [], [f"build-only bases not scanned: {e}"]
    if record is None or ledger is None:
        return [], []
    runtime: set[str] = set()
    labels: dict[str, str] = {}
    for service, bases in sorted(ledger.bases.items()):
        untracked = {u.from_ref for u in ledger.untracked.get(service, ())}
        reaching = record.get(service)
        for ref, base in sorted(bases.items()):
            if base.approved is None or ref in untracked:
                continue
            image = f"{base.repository}@{base.approved.digest}"
            if reaching is None or ref in reaching:
                runtime.add(image)
            else:
                labels.setdefault(image, f"{service}:build-base:{ref}")
    return [ScanTarget(label, image, TIER) for image, label in labels.items()
            if image not in runtime], []


def prior_alerted(paths: BoxPaths, project: str) -> frozenset[str]:
    """The build-only findings the last scan recorded as alerted; none
    (logged) when its record cannot be read: the alert then fires again."""
    try:
        state = read_scan_state(paths.project_scan_state(project)) or {}
    except StateError as e:
        log_warning("cve-scan", f"build-only alert record of {project} unreadable: {e}",
                    paths, project=project)
        return frozenset()
    keys = state.get(BUILD_ONLY_ALERTED, [])
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
        log_warning("cve-scan", f"build-only alert record of {project} is malformed; "
                                f"alerting its build-only findings again", paths, project=project)
        return frozenset()
    return frozenset(keys)


def _key(decision: ProjectDecision, cve: str, package: str) -> str:
    return f"{decision.image_ref} {cve} {package}"


def _hits(decisions: Sequence[ProjectDecision]) -> dict[str, ProjectDecision]:
    """{key: decision} of every quarantine-level finding."""
    return {_key(d, f.finding.cve_id, f.finding.package): d for d in decisions
            for f in d.findings if f.disposition == Disposition.QUARANTINE}


def build_only_alert(project: str, targets: Sequence[ScanTarget],
                     decisions: Sequence[ProjectDecision], prior: frozenset[str],
                     unscanned: Iterable[str]) -> tuple[Alert | None, tuple[str, ...]]:
    """(the alert when a quarantine-level finding in a build-only base is new
    since the last scan, else None; the findings to record as alerted).
    The alert lists every such finding now. A base this scan could not
    scan keeps its recorded findings, so they do not alert again."""
    hits = _hits(decisions)
    missed = set(unscanned)
    keys = set(hits) | {k for k in prior if k.split(" ", 1)[0] in missed}
    if not set(hits) - prior:
        return None, tuple(sorted(keys))
    label = {t.image_ref: t.service.split(":build-base:") for t in targets}
    lines: list[str] = []
    for d in decisions:
        found = hit_lines(d)
        if found:
            service, ref = label.get(d.image_ref, ("?", d.image_ref))
            lines.append(f"  build base {one_line(ref, 200)} of service {one_line(service, 100)} "
                         f"({one_line(d.image_ref, 200)}):")
            lines += found
    body = (f"Nothing is quarantined or blocked for these findings: a build stage of {project} "
            f"uses a base with quarantine-level findings, but that base is not in the running "
            f"image.\n" + "\n".join(lines) +
            "\nTo clear this, move the build stage to a newer or leaner base (an alpine or slim "
            "variant, say) and redeploy.")
    return (Alert("still_running", f"[boxmunge:{project}] findings in build-only bases "
                                   f"(alert only)", body, 0, project=project),
            tuple(sorted(keys)))
