# SPDX-License-Identifier: Apache-2.0
"""What the nightly container-update tells the operator about digests.

One quiet (priority -1) "Supply chain tonight" alert per run lists, per
target, the services applied (with how), those soaking (with when the
cooldown clears), those pending behind a pin, those newly identified and
those whose probe failed, with "signature check failed: <first line>" on a
service whose publisher signature did not check (it soaks like any other).
It also carries the lines of each project trust and untrust not yet told
(supply_chain.trust_notices), which the caller passes in. A night with
none of those sends nothing.

A target's probe failure and its other failures also reach the operator
through container-update's own failure alert; digest drift has its own
normal-priority push (drift_message), with the commands that resolve it.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from boxmunge.cve.alerting import DIGEST_PRIORITY, Alert
from boxmunge.supply_chain.gate import Step, StepKind
from boxmunge.supply_chain.timestamps import to_z

TITLE = "Supply chain tonight"


@dataclass(frozen=True)
class TargetOutcome:
    """A target's plan, the services the run applied and came back healthy
    on (`applied`), and notes on them (a pinned service that stays on its
    patch, say)."""

    target: str
    steps: tuple[Step, ...]
    applied: tuple[str, ...]
    notes: tuple[str, ...] = ()


def _short(digest: str | None) -> str:
    return (digest or "?").removeprefix("sha256:")[:12]


def _lines(outcome: TargetOutcome) -> list[str]:
    lines: list[str] = []
    for step in outcome.steps:
        where = f"{outcome.target}/{step.service}"
        line = None
        if step.kind is StepKind.APPLY and step.service in outcome.applied:
            line = f"{where}: applied {_short(step.digest)} ({step.how})"
        elif step.kind is StepKind.SOAKING:
            assert step.clears_at is not None
            line = (f"{where}: {_short(step.digest)} soaking, cooldown clears "
                    f"{to_z(step.clears_at)}")
        elif step.kind is StepKind.PENDING:
            line = f"{where}: {_short(step.digest)} pending (pinned)"
        elif step.kind is StepKind.IDENTIFIED:
            line = f"{where}: identified as {_short(step.digest)}"
        elif step.kind is StepKind.PROBE_FAILED:
            line = f"{where}: probe failed, nothing changed: {step.detail}"
        if step.warning is not None:
            line = f"{line or where + ': ' + _short(step.digest)}; {step.warning}"
        if line is not None:
            lines.append(line)
    lines.extend(f"{outcome.target}: {note}" for note in outcome.notes)
    return lines


def digest_alert(results: Sequence[TargetOutcome],
                 trusts: Sequence[str] = ()) -> Alert | None:
    """The quiet nightly digest of `results` and the `trusts` lines
    (trust_notices.Notice.line), or None when it has nothing to say."""
    lines = [line for outcome in results for line in _lines(outcome)] + list(trusts)
    if not lines:
        return None
    return Alert(kind="informational", title=TITLE, body="\n".join(lines),
                 priority=DIGEST_PRIORITY)


def drift_message(target: str, steps: Sequence[Step], restore: str) -> tuple[str, str]:
    """(title, body) of the normal-priority push for a target whose
    services run digests the box did not approve. `restore` is the command
    that puts the approved digests back (a redeploy, or Caddy's up)."""
    drifted = [s for s in steps if s.kind is StepKind.DRIFT]
    if not drifted:
        raise ValueError(f"{target} has no digest drift to report")
    lines = [f"{s.service}: {s.detail}" for s in drifted]
    accept = "; ".join(
        f"boxmunge supply-chain accept-drift {target} {s.service} --reason \"...\""
        for s in drifted)
    body = (f"{target} runs images the box did not approve, so container-update changed "
            f"nothing in it tonight.\n" + "\n".join(lines) + "\n"
            f"If the change was intended, the operator accepts it as the supervisor "
            f"account: {accept}. Otherwise run `{restore}`.")
    return f"{target}: digest drift", body

