# SPDX-License-Identifier: Apache-2.0
"""`restore.finalise` for `identity restore`, with the owner asked about each possible loss.

The identity service checks one thing after another and names the first that fails
(contract v2 §6.20). Three of them the owner may accept, each on its own, by typing the
realm name (never with --yes):

- `/args/expected_instance_head`: the instance journal, which records every retired
  realm, lacks the newest entry recorded. Accepted: finalise without that check.
- `/args/expected_journal_head`: the realm's journal lacks the newest entry recorded.
  Accepted: finalise against this box's own older head, or without that check when it
  has none.
- `/args/accept_journal_gap`: what is missing between the snapshot and the journal.

An acceptance covers only what it was asked about and holds for the calls after it. The
refusal is recognised by its code and field alone. The same one again after it was
accepted, or any other refusal (a cut the snapshot doesn't fit, say), ends the restore
with the identity service's own message.

An identity image from before contract 2.4 (one kept by a switch that was refused, say)
doesn't know `expected_instance_head`, the one request field 2.4 added, and answers
`unknown_field` at exactly that field. The realm already waits for its finalise then, and
no switch starts until it has one, so finalise goes on without the check and says so.
"""
from __future__ import annotations

from collections.abc import Callable

from boxmunge.identity.admin_client import AdminClient, IdentityRefusal, NoAnswer

INSTANCE_HEAD = "/args/expected_instance_head"
JOURNAL_HEAD = "/args/expected_journal_head"
JOURNAL_GAP = "/args/accept_journal_gap"


class Refused(Exception):
    """The restore stops here: (message, fix)."""

    def __init__(self, message: str, fix: str):
        self.message, self.fix = message, fix
        super().__init__(f"{message} Fix: {fix}")


def head_arg(head: dict) -> dict:
    return {"seq": head["seq"], "hash": head["hash"]}


def instance_loss(head: dict) -> str:
    """What accepting an instance journal without `head` may lose."""
    return (f"The instance journal records every realm retired on this box, and entry {head['seq']} is the newest "
            f"one known. Going on without it accepts that the record of a realm retired or created by then may be "
            f"missing, so the identity service may no longer know that a realm was retired. Check afterwards that "
            f"no retired realm is back: boxmunge identity realms")


def health_keeps(realm: str) -> str:
    """What stays after the owner didn't accept a missing instance-journal entry, or left before the end."""
    return (f"boxmunge health keeps reporting the missing instance journal entry until a restore finishes or you "
            f"accept its loss with: sudo boxmunge-server identity offbox-adopt {realm}")


def loss_notice(head: dict) -> str:
    """The audited line that keeps an accepted loss traceable."""
    return (f"The owner accepted that the identity instance journal lacks entry {head['seq']} (hash {head['hash']}), "
            f"recorded at {head['at']}.")


def _head_loss(head: dict, behind: dict | None) -> str:
    accepts = ("accepts that revocations journaled after it (disabled users, removed passkeys, ended sessions) "
               "can't be re-applied")
    if behind is not None:
        return (f"This box's journal ends before the off-box head (entry {head['seq']}). Finalising against this "
                f"box's own head (entry {behind['seq']}) {accepts}.")
    return (f"The journal on this box doesn't hold entry {head['seq']}, the newest one recorded. Finalising with the "
            f"journal as it is accepts that revocations it lacks (disabled users, removed passkeys, ended sessions) "
            f"can't be re-applied.")


HEAD_UNCHECKED = ("This identity image can't check the instance journal head (it is from before contract 2.4), so "
                  "the realm is finalised without that check. boxmunge health keeps comparing the instance journal "
                  "with the newest entry recorded.")
GAP_LOSS = ("Finalising anyway accepts that revocations missing from the journal (disabled users, removed passkeys, "
            "ended sessions) can't be re-applied.")


def finalise(idp: AdminClient, call: dict, behind: dict | None, accept: Callable[[str, str, str], None],
             out: Callable[[str], None]) -> tuple[dict, set[str]]:
    """Finalise with `call`'s arguments; `behind` is the box's own journal head when it is older
    than the expected one. `accept(message, prompt, stays)` returns once the owner typed the
    realm name, and raises Refused otherwise. Returns the result and the fields accepted."""
    realm, call = call["realm"], dict(call)
    stays = f"Realm {realm} stays paused (awaiting finalise)."
    accepted: set[str] = set()
    while True:
        try:
            return _call(idp, call), accepted
        except IdentityRefusal as exc:
            if exc.code == "unknown_field" and exc.field == INSTANCE_HEAD and "expected_instance_head" in call:
                del call["expected_instance_head"]
                out(HEAD_UNCHECKED)
                continue
            if exc.code != "conflict" or exc.field not in (INSTANCE_HEAD, JOURNAL_HEAD, JOURNAL_GAP) \
                    or exc.field in accepted:
                raise Refused(f"{exc} {stays}", "Fix what the identity service names, then run the restore "
                                                "again.") from exc
            accepted.add(exc.field)
            out(f"The identity service says: {exc.message}")
            if exc.field == INSTANCE_HEAD:
                out(instance_loss(call.pop("expected_instance_head")))
                stays = f"{stays} {health_keeps(realm)}"
                prompt = "to go on without that record"
            elif exc.field == JOURNAL_HEAD:
                out(_head_loss(call.pop("expected_journal_head"), behind))
                if behind is not None:
                    call["expected_journal_head"] = head_arg(behind)
                prompt = "to go on without those entries"
            else:
                out(GAP_LOSS)
                call["accept_journal_gap"] = True
                prompt = "to accept the gap"
            accept(exc.message, prompt, stays)


def _call(idp: AdminClient, call: dict) -> dict:
    """Finalise ends every member's OIDC secret, and the steps after it deliver new ones, so
    without an answer the restore has to run again even when finalise itself completed."""
    try:
        return idp.call("restore.finalise", call)
    except NoAnswer as exc:
        raise Refused(f"{exc.message} It may still be finishing the restore, or have finished it, so realm "
                      f"{call['realm']} may be paused or already serving. Its member apps haven't been given "
                      f"their new OIDC secrets yet, so sign-in to them fails.",
                      "Wait a minute and check boxmunge health, then run the restore again, even if the realm "
                      "is already serving.") from exc
