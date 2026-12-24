# SPDX-License-Identifier: Apache-2.0
"""The nightly rebuild of the installed release when an approved base moves.

container-update calls rebuild_after_update for each user project it
updated (status succeeded or no_change, a build-only project included),
under the project lock it updated under, after the registry services and
before the nightly autofix, while the autofix window is open; no rebuild
starts once it closed. `container_updates.enabled: false` (host or project)
turns it off with the rest of container-update. Nothing is rebuilt while
an install of the project is open.

The gate (supply_chain.gate.plan_bases) probes each tracked base, records
what it saw and judges it under the project's cooldown. When a base moves
(supply_chain.rebuild.moved_bases), rebuild_installed_locked runs the full
deploy path on the INSTALLED release: a bundle project's release in its
project dir (deploy.redeploy_installed), a git project's installed commit
SHA (git_deploy.deploy_git_locked), never its ref name. It does not pull
and skips the DNS preflight (no host changes, so a resolver blip must not
fail a digest). Inside it (release_digests.rebuilding_on) each tracked
base is built on the digest the gate passed, or its approved one, and an
untracked base only from the local image store. Build, the deploy guard's
scan, user decisions, start and smoke run as for any deploy. The switch
clears the project's autofix pins (a release switch; autofix repatches on
its next scan). On success the moved bases are approved by the gate's
`how` (cooldown, verified, skip_cooldown).

On a failure each moved digest is marked failed and not offered again:
- before the start: production runs as it did. A git rebuild's install is
  abandoned while no hook has run; past that it stays open, starts are
  refused, and an urgent push names the way out.
- after the start (the smoke test failed): under `container_updates.
  strategy: rollback_to_previous` the release is rebuilt once more on the
  bases it ran before and their approvals put back; under `leave_broken`
  the new bases stay. Either way an urgent push says which.

Pushes for a probe failure or an unexpected error go out once per episode
(start_alerts), until a night judges the bases again.
"""
from __future__ import annotations

import io
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from contextlib import redirect_stderr
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, TextIO

from boxmunge import start_alerts
from boxmunge.dns_preflight import not_needed
from boxmunge.deploy_meta import automatic
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.name_clash import Clash, full, log_told, reworded
from boxmunge.notify import notify
from boxmunge.printable_text import printable
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.release import ReleaseStateError, live_ref
from boxmunge.release_txn import (
    load_txn, open_install_reason, stale_reason, start_refusal,
)
from boxmunge.state import StateError
from boxmunge.supply_chain import rebuild
from boxmunge.supply_chain.refs import base_label, is_frontend
from boxmunge.supply_chain.gate import StepKind, plan_bases
from boxmunge.supply_chain.signatures import signature_check
from boxmunge.supply_chain.ledger import How, Ledger, read_ledger, update_ledger
from boxmunge.supply_chain.registry_probe import probe_digest
from boxmunge.supply_chain.release_digests import rebuilding_on
from boxmunge.supply_chain.stance import held
from boxmunge.cmd_hint import cmd_hint

if TYPE_CHECKING:
    from boxmunge.container_update_targets import UpdateTarget
    from boxmunge.paths import BoxPaths

COMPONENT = "rebuild-bases"
CONTAINER_UPDATE_UNIT = "boxmunge-container-update"   # the timer that runs a rebuild
ROLLBACK = "rollback_to_previous"
# Container-update statuses after which the bases are judged: the update
# ran to its end and the project runs its approved release.
_AFTER = frozenset({"succeeded", "no_change"})
_SHA = re.compile(r"[0-9a-f]{40}")
# A log record on stderr (boxmunge.log), not the deploy's own message.
_LOG_LINE = re.compile(r"\d{4}-\d\d-\d\dT\S+ [A-Z]+ ")
_WHY_KEPT = 1500
_SEE_LOG = "What failed is in the deploy's log entries before this one, or in the journal."
_NO_DNS = "a rebuild of the installed release changes no host"
# start_alerts record and reasons for the once-per-episode pushes.
_EPISODES = ("probe_failed", "not_judged")
_EPISODE_WITHIN = timedelta(days=3650)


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


def _what_failed(stderr: str, rc: int) -> str:
    """The deploy's own error text, from its first ERROR on, without the
    log records (the log has those), at most _WHY_KEPT characters."""
    lines = [line for line in stderr.splitlines() if not _LOG_LINE.match(line)]
    start = next((i for i, line in enumerate(lines) if "ERROR" in line), None)
    if start is None:
        return f"the deploy path exited {rc} (its output is in the journal)"
    text = printable("\n".join(lines[start:])).strip()
    return text if len(text) <= _WHY_KEPT else text[:_WHY_KEPT] + " [...]"


def _git(paths: BoxPaths, project: str) -> bool:
    return (paths.project_dir(project) / "repo").exists()


def _installed_sha(paths: BoxPaths, project: str) -> str:
    """The git project's installed commit. Raises ValueError for anything
    but a commit SHA (the rebuild never names a ref)."""
    try:
        sha = live_ref(paths, project)
    except (ReleaseStateError, StateError) as e:
        raise ValueError(str(e)) from e
    if not _SHA.fullmatch(sha):
        raise ValueError(f"{project}'s installed release is recorded as {sha!r}, not a "
                         f"commit SHA, so the rebuild cannot name the commit that runs")
    return sha


def _attempt(paths: BoxPaths, project: str, built_on: Mapping[str, str],
             component: str, sha: str | None) -> tuple[int, str]:
    """One run of the deploy path on the installed release (a git
    project's commit `sha`), built on `built_on`: (exit code, what
    failed)."""
    from boxmunge.commands.deploy import deploy_eligible, redeploy_installed
    tee = _Tee(sys.stderr)
    with automatic(CONTAINER_UPDATE_UNIT), rebuilding_on(built_on), not_needed(_NO_DNS), redirect_stderr(tee):
        if not deploy_eligible(project, paths):
            rc = 1
        elif sha is None:
            rc = redeploy_installed(project, paths, None, False, False, component, pull=False)
        else:
            from boxmunge.commands.git_deploy import GitDeploy, deploy_git_locked
            rc = deploy_git_locked(project, paths, GitDeploy(
                sha=sha, source="git", component=component, pull=False))
    return rc, ("" if rc == 0 else _what_failed(tee.kept.getvalue(), rc))


def _close_install(paths: BoxPaths, project: str, sha: str | None) -> str | None:
    """After a git rebuild of commit `sha` that stopped before its start:
    abandon its install while no hook has run. Only the rebuild's own
    install is touched: rebuild_installed_locked refuses to start while
    any is open, so one open now that is a git install of `sha` replacing
    `sha` is the one this rebuild opened. None when nothing is left open,
    else the state and the ways out, first (starts are refused while it is
    open)."""
    if sha is None:
        return None
    try:
        txn = load_txn(paths, project)
    except ReleaseStateError as e:
        return (f"An install record of {project} cannot be read ({e}); starts are refused "
                f"until it is resolved.")
    if txn is None:
        return None
    refusal = start_refusal(paths, project, txn, stale_reason(paths, project, txn))
    if (txn.source, txn.ref, txn.replaced_ref) != ("git", sha, sha):
        return (f"An install of {project} is open that this rebuild did not open; it was "
                f"left as it is, and starts are refused: {refusal}.")
    if not txn.data_may_have_changed():
        from boxmunge.commands.install_abandon import abandon_locked
        if abandon_locked(project, paths) == 0:
            return None
    return (f"The rebuild's install of {project} is open, and starts are refused: "
            f"{refusal}. Finishing it builds on each base's registry digest at that time "
            f"(the failed one while its tag names it).")


def _back_steps(project: str, before: Ledger, bases: Mapping[str, Mapping[str, str]]) -> str:
    """How to run this release on the bases it ran before: no command
    does it, so the exact edit and deploy."""
    was = rebuild.answers(before, {})   # each tracked base's approved digest before
    pins = "; ".join(
        f"in service {service}'s Dockerfile change `{base_label(ref)}` to "
        f"`{base_label(ref)}@{was[ref]}`" + ("" if is_frontend(ref) else " (and each "
                                             f"--from={ref} to --from={ref}@{was[ref]})")
        for service, refs in sorted(bases.items()) for ref in sorted(refs))
    return (f"boxmunge will not retry {rebuild.moved_text(bases)}. To run this release on the "
            f"bases it ran before, pin them: {pins}, then deploy that release (a git project: "
            f"commit it, then `{cmd_hint('prod-deploy ' + project)}`; a bundle: upload it, then "
            f"`{cmd_hint('prod-deploy ' + project)}`). Not `prod-deploy --redeploy`: it builds on "
            f"each tag's current digest, the failed one while the tag names it. Not "
            f"`rollback {project}`: it returns to the release before this one and restores "
            f"that release's older data snapshot.")


def rebuild_installed_locked(paths: BoxPaths, project: str,
                             bases: Mapping[str, Mapping[str, str]], *,
                             hows: Mapping[str, Mapping[str, How]], strategy: str,
                             component: str = COMPONENT) -> int:
    """Build and start the installed release again with each base in
    `bases` ({build service: {FROM ref: digest}}) moved, every other
    tracked base at its approved digest (module docstring). `hows` gives
    the approval of each moved base, by the same keys; `strategy` is the
    project's container_updates.strategy, for a failure after the start.
    The caller holds the project lock. Returns the deploy's exit code (1
    also when the rebuild could not run, or did not build on a moved
    base)."""
    if {s: set(r) for s, r in bases.items()} != {s: set(r) for s, r in hows.items()}:
        raise ValueError("hows must name exactly the moved bases")
    moved = rebuild.moved_text(bases, hows)
    install = open_install_reason(paths, project)
    try:
        if install is not None:
            raise ValueError(f"an install is open ({install})")
        sha = _installed_sha(paths, project) if _git(paths, project) else None
        before = read_ledger(paths, project)
        built_on = rebuild.answers(before, bases)
    except (StateError, ValueError) as e:
        return _push(paths, project, f"{project}: base image rebuild not run",
                     f"{project} was not rebuilt on {moved}: {e}", priority=0)
    print(f"Rebuilding {project} on {moved}...")
    log_operation(component, f"Rebuilding the installed release on {moved}", paths,
                  project=project)
    rc, why = _attempt(paths, project, built_on, component, sha)
    if rc == 0:
        return _succeeded(paths, project, bases, hows, moved, component)
    after = read_ledger(paths, project)
    if not _started(after, bases):
        return _not_started(paths, project, bases, moved, why, rc, sha)
    return _broken(paths, project, before, bases, moved, why, strategy, component, sha)


def _started(ledger: Ledger, bases: Mapping[str, Mapping[str, str]]) -> bool:
    """Whether the failed rebuild got past its start: the switch recorded
    the new bases (the deploy path records what production runs)."""
    return any((e := ledger.bases.get(s, {}).get(ref)) is not None
               and e.approved is not None and e.approved.digest == digest
               for s, refs in bases.items() for ref, digest in refs.items())


def _succeeded(paths: BoxPaths, project: str, bases: Mapping[str, Mapping[str, str]],
               hows: Mapping[str, Mapping[str, How]], moved: str, component: str) -> int:
    missed: tuple[str, ...] = ()

    def approve(ledger: Ledger) -> Ledger:
        nonlocal missed
        out, missed = rebuild.record_rebuilt(ledger, bases, hows, _now())
        return out
    update_ledger(paths, project, approve)
    if missed:
        return _push(paths, project, f"{project}: base image rebuild failed",
                     f"{project} was rebuilt, but not on {', '.join(missed)} (its build "
                     f"takes that base from elsewhere); that digest is not tried again.",
                     priority=0)
    log_operation(component, f"Rebuilt the installed release on {moved}", paths,
                  project=project)
    return 0


def _not_started(paths: BoxPaths, project: str, bases: Mapping[str, Mapping[str, str]],
                 moved: str, why: str, rc: int, sha: str | None) -> int:
    update_ledger(paths, project, lambda ledger: rebuild.record_failed(ledger, bases))
    left_open = _close_install(paths, project, sha)
    head = [left_open] if left_open else []
    body = "\n".join(head + [
        f"{project} was not rebuilt on {moved}; production runs as it did. That digest is "
        f"not tried again: a newer digest of the tag will be, once it has soaked. To build "
        f"on the tag's current digest now, run `boxmunge {redeploy_or_bare(paths, project)}`."])
    return _push(paths, project, f"{project}: base image rebuild failed", body, why=[why],
                 priority=1 if left_open else 0, rc=rc)


def _broken(paths: BoxPaths, project: str, before: Ledger,
            bases: Mapping[str, Mapping[str, str]], moved: str, why: str, strategy: str,
            component: str, sha: str | None) -> int:
    """The rebuild started and then failed (its smoke test, say): the new
    bases run. Under rollback_to_previous build once more on the bases it
    ran before and put their approvals back."""
    update_ledger(paths, project, lambda ledger: rebuild.record_failed(ledger, bases))
    if strategy != ROLLBACK:
        return _push(paths, project, f"{project}: rebuilt release is failing", "\n".join([
            f"{project} runs on {moved} now, and it failed its checks after the start "
            f"(container_updates.strategy: leave_broken keeps it running).",
            _back_steps(project, before, bases)]), why=[why], priority=1)
    previous = rebuild.answers(before, {})
    rc, again = _attempt(paths, project, previous, component, sha)
    if rc == 0:
        update_ledger(paths, project, lambda ledger: _restore(ledger, before, bases))
        return _push(paths, project, f"{project}: rebuilt release failed its checks",
                     f"{project} failed its checks after the start on {moved}; boxmunge "
                     f"will not retry that digest. It was rebuilt on the bases it ran "
                     f"before, and runs them again (container_updates.strategy: "
                     f"rollback_to_previous).", why=[why], priority=1)
    back = rebuild.moved_text({s: {r: previous[r] for r in refs} for s, refs in bases.items()})
    if _started(read_ledger(paths, project), {s: {r: previous[r] for r in refs}
                                              for s, refs in bases.items()}):
        state = (f"Rebuilding it on the bases it ran before ({back}) started, but failed "
                 f"its checks too: what fails is not the new base. It runs {back} now.")
        head: list[str] = []
    else:
        left_open = _close_install(paths, project, sha)
        head = [left_open] if left_open else []
        state = (f"Rebuilding it on the bases it ran before ({back}) failed before its "
                 f"start, so it still runs {moved}. " + _back_steps(project, before, bases))
    return _push(paths, project, f"{project}: rebuilt release failed its checks",
                 "\n".join(head + [f"{project} failed its checks after the start on {moved}.",
                                    state]), why=[again, why], priority=1)


def _restore(ledger: Ledger, before: Ledger, bases: Mapping[str, Mapping[str, str]]) -> Ledger:
    """Each moved base's approval as it was before the rebuild, keeping
    its new digest's failure."""
    out = {s: dict(refs) for s, refs in ledger.bases.items()}
    for service, refs in bases.items():
        for ref, digest in refs.items():
            was = before.bases[service][ref]
            entry = out.get(service, {}).get(ref)
            if entry is not None:
                out[service][ref] = replace(entry, approved=was.approved, last_failed=digest)
    return replace(ledger, bases=out)


def _push(paths: BoxPaths, project: str, title: str, body: str, *, priority: int,
          why: Sequence[str] = (), rc: int = 1) -> int:
    """Log and alert a failure. `why` is what the deploy path printed, for
    the box's owner: it may name another project. The project's log entry
    points to the deploy's own entries instead."""
    said = Clash("\n".join([body, *why]), f"{body}\n{_SEE_LOG}") if why else body
    log_told(log_error, COMPONENT, [reworded(lambda word: f"{title}: {word(said)}")],
             paths, project)
    notify(paths, title, full(said), component=COMPONENT, project=project, priority=priority)
    return rc


def _episode(paths: BoxPaths, project: str, kind: str, title: str, body: str) -> None:
    """A push once per episode of `kind` (start_alerts), retried next night
    while it is not delivered."""
    record = f"{project}.{COMPONENT}"
    if start_alerts.alerted_recently(paths, record, kind, _now(), _EPISODE_WITHIN):
        return
    if notify(paths, title, body, component=COMPONENT, project=project, priority=0):
        start_alerts.record_or_warn(paths, record, kind, _now(), COMPONENT)


def _episode_over(paths: BoxPaths, project: str) -> None:
    for kind in _EPISODES:
        start_alerts.forget(paths, f"{project}.{COMPONENT}", kind)


def rebuild_moved_bases(paths: BoxPaths, target: UpdateTarget, *, until: datetime,
                        probe: Callable[[str], str] = probe_digest) -> list[str]:
    """Judge the project's tracked bases tonight and rebuild the installed
    release on those that moved, unless `until` (the nightly window's end)
    passed first. Returns the nightly digest's lines."""
    project = target.name
    install = open_install_reason(paths, project)
    if install is not None:
        log_warning(COMPONENT, f"Bases not judged: an install is open ({install})", paths,
                    project=project)
        return [f"not rebuilt: an install is open ({install})"]
    before = read_ledger(paths, project)
    holds = held(paths, project, target.update_stance)
    now = _now()
    planned, steps = plan_bases(before, now=now, hours=target.cooldown_hours,
                                held=holds.why, verified=signature_check(paths, project, now),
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
        _episode(paths, project, "probe_failed", f"{project}: base image probe failed",
                 f"The registry could not say which digest each base of {project} names "
                 f"now, so nothing is rebuilt until it can (this push is sent once until "
                 f"then): {why}")
        return lines
    _episode_over(paths, project)
    if planned != before:
        update_ledger(paths, project, lambda ledger: _unchanged(paths, project, ledger,
                                                                before, planned))
    moves = rebuild.moved_bases(steps)
    lines += list(moves.held)
    if moves.digests:
        moved = rebuild.moved_text(moves.digests, moves.hows)
        if _now() >= until:
            log_warning(COMPONENT, f"Not rebuilt on {moved}: the nightly window closed at "
                        f"{until.isoformat()}; the next run rebuilds", paths, project=project)
            return lines + [f"not rebuilt on {moved}: the nightly window closed"]
        rc = rebuild_installed_locked(paths, project, moves.digests, hows=moves.hows,
                                      strategy=target.strategy)
        lines.append(f"rebuilt on {moved}" if rc == 0 else
                     f"rebuild on {moved} failed; the push says why")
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
        lines = rebuild_moved_bases(paths, target, until=until)
    except Exception as e:  # noqa: BLE001 — reported; the next project goes on
        why = f"{type(e).__name__}: {e}"
        log_error(COMPONENT, f"Bases not judged: {why}", paths, project=target.name)
        _episode(paths, target.name, "not_judged", f"{target.name}: base images not judged",
                 f"container-update could not judge or rebuild the bases of {target.name} "
                 f"(this push is sent once until a night judges them): {why}")
        lines = [f"bases not judged: {why}"]
    result.setdefault("notes", []).extend(f"bases: {line}" for line in lines)
