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
with the identity service's own message and what to do next (`_refused`). The identity
service never resumes a finalise by itself. The same restore run again places the snapshot
again; a finalise that had only begun then resumes with the same arguments (a gap may be
accepted on top), and any later one is ended and starts over (§9.3).

So a restore run again sends its own arguments first. Only when the service refuses them at
exactly `/args`, which says that a finalise is open with others, does it send the ones kept
from the earlier run (finalise_record). Those never go first: without an open finalise, a gap
accepted earlier would be accepted again without a question. The instance journal's head is
this run's own at every call, with what the owner said about it in this run.

Kept arguments are sent only when they have this run's --incident-cut. The cut decides which
entries are replayed, so another one would bring the realm back, and serve it, in a way this
run didn't ask for: the restore stops before it sends them and names both (`_not_this_one`).

A realm set aside at start-up (`start_up_failed`) takes a finalise too, but answers
`realm_not_ready` while the service reads the store just placed, so that is asked again a
few times (`READING_TRIES`).

An identity image from before contract 2.4 (one kept by a switch that was refused, say)
doesn't know `expected_instance_head`, the one request field 2.4 added, and answers
`unknown_field` at exactly that field. The realm already waits for its finalise then, and
no switch starts until it has one, so finalise goes on without the check and says so.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from boxmunge.identity.admin_client import AdminClient, IdentityRefusal, NoAnswer
from boxmunge.identity.finalise_record import SentArgs

INSTANCE_HEAD = "/args/expected_instance_head"
JOURNAL_HEAD = "/args/expected_journal_head"
JOURNAL_GAP = "/args/accept_journal_gap"
SET_ASIDE = "start_up_failed"
STILL_WORKING_EVERY = 60.0
READING_TRIES, READING_WAIT = 12, 5.0
sleep = time.sleep
JOURNAL_WORDS = {"complete": "journal complete", "gap": "journal incomplete (the gap was accepted)",
                 "missing": "no journal (its loss was accepted)"}
AGAIN = "Fix what the identity service names, then run the restore again."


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
             out: Callable[[str], None], sent: SentArgs, *, set_aside: bool = False) -> tuple[dict, set[str]]:
    """Finalise with `call`'s arguments, or the ones `sent` kept when an earlier finalise is still
    open with them. `behind` is the box's own journal head when it is older than the expected one.
    `accept(message, prompt, stays)` returns once the owner typed the realm name, and raises
    Refused otherwise. `set_aside`: the realm is `start_up_failed`. Returns the result and the
    fields accepted in this run."""
    realm, call, cut = call["realm"], dict(call), call.get("replay_until_seq")
    stays = f"Realm {realm} stays paused{'' if set_aside else ' (awaiting finalise)'}."
    accepted: set[str] = set()
    settled: set[str] = set()       # what can't be asked about again: accepted, or part of an earlier call
    while True:
        sent.sending(call)
        try:
            return _call(idp, call, out, READING_TRIES if set_aside else 0), accepted
        except IdentityRefusal as exc:
            if exc.code == "unknown_field" and exc.field == INSTANCE_HEAD and "expected_instance_head" in call:
                del call["expected_instance_head"]
                out(HEAD_UNCHECKED)
                continue
            if exc.code == "conflict" and exc.field == "/args":
                sent.not_recorded(call)
                earlier = sent.newest(cut)
                if earlier is None:
                    raise _not_this_one(exc, stays, realm, cut, sent) from exc
                out(f"An earlier restore of realm {realm} from this snapshot was interrupted while it finished: "
                    f"going on with it, with the answers given then.")
                call = earlier | {k: v for k, v in call.items() if k == "expected_instance_head"}
                settled |= {JOURNAL_HEAD} | ({JOURNAL_GAP} if "accept_journal_gap" in call else set())
                continue
            if exc.code == "conflict" and exc.field in (JOURNAL_HEAD, JOURNAL_GAP):
                sent.only(call)
            if exc.code != "conflict" or exc.field not in (INSTANCE_HEAD, JOURNAL_HEAD, JOURNAL_GAP) \
                    or exc.field in settled:
                raise _refused(exc, stays, set_aside) from exc
            accepted.add(exc.field)
            settled.add(exc.field)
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


def _not_this_one(exc: IdentityRefusal, stays: str, realm: str, cut: int | None, sent: SentArgs) -> Refused:
    """A finalise is open, and no kept arguments with this run's cut are the ones it has."""
    cuts = sent.cuts()
    if not cuts:
        return Refused(f"{exc} {stays}", _no_earlier_answers(realm, sent))
    then = cuts[0]
    same = "without --incident-cut" if then is None else f"with --incident-cut {then}"
    return Refused(
        f"An earlier restore of realm {realm} from this snapshot was interrupted while it finished. By the answers kept "
        f"on this box, its --incident-cut was {_cut_text(then)} and this run's is {_cut_text(cut)}, so this run did not go on with it. {stays}",
        f"Either run the restore again {same}, which finishes the earlier one: the realm comes back as that choice "
        f"asks, and serves sign-ins that way. Or restore another snapshot, which ends the earlier one. After either, "
        f"this snapshot can be restored with the --incident-cut you want. To list them: sudo boxmunge-server identity "
        f"restore {realm}")


def _cut_text(cut: int | None) -> str:
    return "none" if cut is None else str(cut)


def _no_earlier_answers(realm: str, sent: SentArgs) -> str:
    kept = (f"can't be read from {sent.path}" if sent.unreadable else "are not kept on this box")
    return (f"An earlier restore of this realm from the same snapshot was interrupted while it finished, and the answers "
            f"it was given {kept}. If you gave another --incident-cut then, run the restore again with that one. "
            f"Otherwise restore another snapshot, which ends the earlier restore; after that this one can be restored "
            f"too. To list them: sudo boxmunge-server identity restore {realm}")


def _refused(exc: IdentityRefusal, stays: str, set_aside: bool) -> Refused:
    """The refusals nobody can accept: what each one asks of the owner."""
    fix = {"snapshot_changed": "Run the same restore again: it puts the snapshot back as it was taken. If it is "
                               "refused again, restore another snapshot.",
           "export_too_slow": "This doesn't mean that the snapshot is damaged: the disk was too slow to check it in "
                              "time. Run the restore again when the disk is less busy.",
           "internal": "Check boxmunge health, then run the restore again.",
           "realm_not_ready": "Check boxmunge health for the realm, then run the restore again."}.get(exc.code, AGAIN)
    if exc.code == "conflict" and exc.field == "/args/realm":
        fix = (f"{AGAIN} It is not tried again on its own: a sign-in gate host that another realm holds, say, has to "
               f"be freed there first.")
        if set_aside:
            fix += (" If it says that the realm isn't waiting for a restore, bring the realm back instead: "
                    "sudo boxmunge-server identity retry-start-up")
    return Refused(f"{exc} {stays}", fix)


@contextmanager
def _still_working(realm: str, out: Callable[[str], None]) -> Iterator[None]:
    """Finalise may take minutes on a large realm: a line now and then says it is not stuck."""
    done, began = threading.Event(), time.monotonic()

    def tell() -> None:
        while not done.wait(STILL_WORKING_EVERY):
            out(f"Still finishing the restore of realm {realm} ({time.monotonic() - began:.0f} s so far; a large "
                f"realm can take several minutes).")
    teller = threading.Thread(target=tell, daemon=True)
    teller.start()
    try:
        yield
    finally:
        done.set()
        teller.join()


def _call(idp: AdminClient, call: dict, out: Callable[[str], None], reading_tries: int) -> dict:
    """Finalise ends every member's OIDC secret, and the steps after it deliver new ones, so
    without an answer the restore has to run again even when finalise itself completed."""
    try:
        with _still_working(call["realm"], out):
            while True:
                try:
                    return idp.call("restore.finalise", call)
                except IdentityRefusal as exc:
                    if exc.code != "realm_not_ready" or not reading_tries:
                        raise
                reading_tries -= 1
                sleep(READING_WAIT)
    except NoAnswer as exc:
        raise Refused(f"{exc.message} It may still be finishing the restore, or have finished it, so realm "
                      f"{call['realm']} may be paused or already serving. Its member apps haven't been given "
                      f"their new OIDC secrets yet, so sign-in to them fails.",
                      "Wait a minute and check boxmunge health, then run the restore again, even if the realm "
                      "is already serving.") from exc
