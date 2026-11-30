# SPDX-License-Identifier: Apache-2.0
"""What the nightly container-update tells the operator about digests.

One quiet (priority -1) "Supply chain tonight" alert per run lists, per
target, the services applied (with how), those soaking (with when the
cooldown clears), those pending behind a pin, those newly identified and
those whose probe failed, with "signature check failed: <first line>" on a
service whose publisher signature did not check (it soaks like any other).
It also tells of each project trust (supply-chain trust, which an agent
may make) created since the previous notice, once, with its attestation
and the command that undoes it: trust_notices, then mark_trust_notices
once the alert is out. The notice's state is
`state/supply-chain/trust-notices.json` ({"last_sent": "<ISO Z>"}),
written by the nightly run (root) and read through fs_nofollow. A night
with none of those sends nothing.

A target's probe failure and its other failures also reach the operator
through container-update's own failure alert; digest drift has its own
normal-priority push (drift_message), with the commands that resolve it.
"""
from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from boxmunge.cve.alerting import DIGEST_PRIORITY, Alert
from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.state import StateError
from boxmunge.supply_chain.decisions import read_decisions
from boxmunge.supply_chain.gate import Step, StepKind
from boxmunge.supply_chain.timestamps import parse_z, to_z

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

TITLE = "Supply chain tonight"
ATTESTATION_SHOWN = 300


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
    (trust_notices), or None when it has nothing to say."""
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


def _last_sent(paths: BoxPaths, now: datetime) -> datetime | None:
    path = paths.supply_chain_notice_state
    try:
        text = read_text_nofollow_or_none(path)
        if text is None:
            return None
        doc = json.loads(text)
        if not isinstance(doc, dict) or set(doc) != {"last_sent"}:
            raise ValueError('expected exactly {"last_sent"}')
        sent = parse_z(doc["last_sent"], "last_sent")
    except (OSError, UnicodeDecodeError, ValueError) as e:
        raise StateError(f"{path} is not a trust-notice record: {e}") from e
    if sent > now:
        raise StateError(f"{path} says the last trust notice went out at {to_z(sent)}, "
                         f"in the future: remove the file and the next run reports every "
                         f"project trust again")
    return sent


def _projects_with_decisions(paths: BoxPaths) -> list[str]:
    folder = paths.supply_chain_decisions(None).parent
    if not folder.is_dir():
        return []
    return sorted(p.stem for p in folder.glob("*.json") if not p.name.startswith("."))


def trust_notices(paths: BoxPaths, now: datetime) -> list[str]:
    """One line per project trust created after the last notice and at or
    before `now`, oldest first. Raises StateError when the notice state or
    a decisions file cannot be read."""
    since = _last_sent(paths, now)
    found = []
    for project in _projects_with_decisions(paths):
        try:
            decisions = read_decisions(paths, project)
        except ValueError as e:   # a file whose name is no project name
            raise StateError(f"{paths.supply_chain_decisions(None).parent}: {e}") from e
        found += [d for d in decisions if d.kind == "trust" and d.identity is not None
                  and (since is None or d.created_at > since) and d.created_at <= now]
    lines = []
    for d in sorted(found, key=lambda d: d.created_at):
        assert d.identity is not None and d.project is not None
        because = (d.attestation or "").strip()
        if len(because) > ATTESTATION_SHOWN:
            because = because[:ATTESTATION_SHOWN] + "..."
        lines.append(f"{d.actor} trusted publisher {d.name} ({d.identity.issuer}, "
                     f"{d.identity.subject_regexp}) for {d.project} because: {because}. "
                     f"Undo: boxmunge supply-chain untrust {d.project} {d.id}")
    return lines


def mark_trust_notices(paths: BoxPaths, now: datetime) -> None:
    """Record that the trusts up to `now` have been told."""
    atomic_write_text(paths.supply_chain_notice_state,
                      json.dumps({"last_sent": to_z(now)}) + "\n", 0o640, refuse_link=True)
