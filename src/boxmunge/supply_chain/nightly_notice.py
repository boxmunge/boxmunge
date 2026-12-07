# SPDX-License-Identifier: Apache-2.0
"""What the nightly container-update tells the operator about digests.

One quiet (priority -1) "Supply chain tonight" alert per run, in plain
words, grouped by what happened: could not check (probe failed), held (behind
a pin or the manual update stance; names the approve command), updated,
waiting (soaking, with when it clears), first seen (identified: recorded as
the approved baseline) and signature checks that failed, then free-text notes.
Each group says whether the operator needs to do anything, and the opening
line says so for the whole night. A group lists at most GROUP_LIMIT services,
then "and K more". A night with none of those sends nothing. The project
trusts and untrusts not yet told (supply_chain.trust_notices) go in a push of
their own, "Publisher trust changed" (trust_alert).

A target's probe failure and its other failures also reach the operator
through container-update's own failure alert; digest drift has its own
normal-priority push (drift_message), with the commands that resolve it.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from boxmunge.cve.alerting import DIGEST_PRIORITY, Alert
from boxmunge.supply_chain.gate import Step, StepKind
from boxmunge.supply_chain.stance import PINNED
from boxmunge.supply_chain.timestamps import to_z

TITLE = "Supply chain tonight"
TRUST_TITLE = "Publisher trust changed"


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


# Why an image was applied, in words (gate.How values the gate applies on).
_HOW = {"cooldown": "its cooldown passed", "verified": "signed by a trusted publisher",
        "approve": "approved by the operator", "skip_cooldown": "cooldown skipped by the operator"}

GROUP_LIMIT = 3   # lines shown per group; the rest are "and K more"

_FIRST_SEEN = ("First seen: boxmunge recorded the images these services are running now "
               "as your approved baseline. Nothing was changed; no action needed.")
_UPDATED = "Updated: these services now run a newer image. No action needed."
_WAITING = ("Waiting: a newer image is soaking (a safety delay) and is applied "
            "after the time shown; no action needed.")
_HELD = ("Held: a newer image is ready but is not applied until you say so. To apply it: "
         "`boxmunge supply-chain approve <project> <service>`.")
_HELD_PINNED = " To stop holding a pinned service: `boxmunge supply-chain unpin <project> <service>`."
_HELD_UNIDENTIFIED = ("Held, not yet identified: a newer image is ready, but boxmunge has not "
                      "yet identified the image these services run, so approve cannot move "
                      "them. Tonight's container-update identifies them; no action needed.")
_COULD_NOT_CHECK = ("Could not check: boxmunge could not ask the registry about these, so nothing "
                    "was changed for them. It is tried again next night; to retry now run "
                    "`boxmunge container-update <project>`.")
_SIGNATURE = ("Signature check failed: these images are not treated as signed, so they "
              "wait out the normal soak. Nothing was changed.")
_NOTES = "Other notes:"
DETAIL_LIMIT = 110   # a probe error can run to 800 characters; the push holds 1024
_NO_ACTION = "No action needed."
_HEADER = "What the nightly container update did to your approved images."
_DIGEST_KEY = "Image codes are the first 12 characters of each image's digest."


@dataclass(frozen=True)
class _Group:
    heading: str
    lines: list[str]
    needs_action: bool = False
    name: str = ""


def _brief(text: str) -> str:
    """`text` cut at a word boundary to DETAIL_LIMIT, with an ellipsis."""
    if len(text) <= DETAIL_LIMIT:
        return text
    return text[:DETAIL_LIMIT].rsplit(" ", 1)[0].rstrip(",;:.") + "..."


def _informational(note: str) -> bool:
    """Notes that need nothing from the operator. Every producer, decided
    (base notes arrive as "bases: <line>", rebuild_bases.py):
      - "runs its autofix patch" (container_update_apply): informational.
      - "<svc> FROM x: newer base image .. is soaking, rebuilt after .."
        (rebuild.base_lines): informational, recurs while it soaks.
      - "rebuilt on ..": informational.
      - "not rebuilt on ..: the nightly window closed": informational; the
        next run rebuilds (its log line says so).
    Everything else may need action: "not rebuilt until approved" and "is not
    rebuilt: one build resolves it once" (holds), "could not check, nothing
    rebuilt", "rebuild on .. failed", "bases not judged", "not rebuilt: an
    install is open", and any note not listed here."""
    line = note.removeprefix("bases: ")
    return ("runs its autofix patch" in line
            or ("newer base image" in line and "is soaking, rebuilt after" in line)
            or line.startswith("rebuilt on ")
            or (line.startswith("not rebuilt on ") and line.endswith("the nightly window closed")))


def _groups(results: Sequence[TargetOutcome]) -> list[_Group]:
    (first, updated, waiting, held, held_new, failed, signature,
     notes) = ([] for _ in range(8))
    pinned = False
    for outcome in results:
        for step in outcome.steps:
            where = f"{outcome.target}/{step.service}"
            code = _short(step.digest)
            if step.kind is StepKind.APPLY and step.service in outcome.applied:
                how = _HOW.get(step.how or "", step.how)
                updated.append(f"{where}: now {code} ({how})")
            elif step.kind is StepKind.SOAKING:
                assert step.clears_at is not None
                waiting.append(f"{where}: {code}, until {to_z(step.clears_at)}")
            elif step.kind is StepKind.PENDING:
                assert step.held is not None
                if step.unidentified:
                    held_new.append(f"{where}: {code} ({step.held})")
                    continue
                pinned = pinned or step.held == PINNED
                held.append(f"{where}: {code} ({step.held})")
            elif step.kind is StepKind.IDENTIFIED:
                first.append(f"{where}: {code}")
            elif step.kind is StepKind.PROBE_FAILED:
                failed.append(f"{where}: {_brief(step.detail)}")
            if step.warning is not None:
                signature.append(f"{where}: {step.warning}")
        notes.extend(f"{outcome.target}: {note}" for note in outcome.notes)
    note_action = any(not _informational(n) for o in results for n in o.notes)
    return [g for g in (
        _Group(_COULD_NOT_CHECK, failed, True, "Could not check"),
        _Group(_HELD + (_HELD_PINNED if pinned else ""), held, True, "Held"),
        _Group(_HELD_UNIDENTIFIED, held_new),
        _Group(_UPDATED, updated), _Group(_WAITING, waiting),
        _Group(_FIRST_SEEN, first), _Group(_SIGNATURE, signature),
        _Group(_NOTES, notes, note_action, "the notes")) if g.lines]


def _render(group: _Group) -> str:
    shown = group.lines[:GROUP_LIMIT]
    if len(group.lines) > GROUP_LIMIT:
        shown.append(f"and {len(group.lines) - GROUP_LIMIT} more")
    return "\n".join([group.heading, *(f"- {line}" for line in shown)])


def digest_alert(results: Sequence[TargetOutcome]) -> Alert | None:
    """The quiet nightly digest of `results`, or None when it has nothing to say.
    Lines are grouped by what happened, each group saying in words whether the
    operator needs to do anything; groups that may need action come first."""
    groups = _groups(results)
    if not groups:
        return None
    names = [g.name for g in groups if g.needs_action]
    head = f"Action may be needed: see {' and '.join(names)} below." if names else _NO_ACTION
    parts = [f"{_HEADER} {head}", *map(_render, groups)]
    if any(g.heading not in (_NOTES, _SIGNATURE) for g in groups):
        parts.append(_DIGEST_KEY)
    return Alert(kind="informational", title=TITLE, body="\n\n".join(parts),
                 priority=DIGEST_PRIORITY)


def trust_alert(lines: Sequence[str]) -> Alert | None:
    """The quiet "Publisher trust changed" push of the trust notice `lines`
    (trust_notices.Notice.line), or None when there are none."""
    if not lines:
        return None
    return Alert(kind="informational", title=TRUST_TITLE, body="\n".join(lines),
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

