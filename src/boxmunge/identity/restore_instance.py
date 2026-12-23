# SPDX-License-Identifier: Apache-2.0
"""The instance journal a restore leaves on the box, judged before anything stops.

The identity service knows only the realms its instance journal names. A new service
starts with an empty one, so on a rebuilt box the newest copy extends it and is put down.
But once a realm was created there before the restore, that journal has entries of its
own, no copy extends it any more, and it stays. Then:

- when it doesn't name the realm being restored, finalise could never complete: the
  restore is refused, and the fix is to start from an empty identity service;
- when it lacks the newest entry recorded, the owner is asked about exactly that, and told
  when the newest copy does hold the entry but can't be put down.

What can't be judged here (a journal boxmunge can't read) is left to finalise.
"""
from __future__ import annotations

import os
from collections.abc import Callable

from boxmunge.identity.backup_store import INSTANCE, Store
from boxmunge.identity.idp_runtime import Runtime
from boxmunge.identity.journal_copies import JournalCopyError, Parsed
from boxmunge.identity.restore_finalise import Refused, health_keeps, instance_loss
from boxmunge.identity.restore_source import View, checked_plain, holds, newest_journal

INSTANCE_JOURNAL = "instance.jsonl"
START_OVER = ('follow "Restore before you deploy on a rebuilt box" under "Identity backups off-box" in OPERATIONS.md: '
              "set this box's new identity data aside, restore, then deploy the projects again")


def head_to_check(store: Store, runtime: Runtime, view: View, realm: str, realm_id: str, placed: int | None,
                  accept: Callable[[str, str, str], None], out: Callable[[str], None]) -> dict | None:
    """The newest instance-journal head recorded, for finalise to check; None when there is none
    or the owner went on without it. `placed` is the copy the restore puts down, if any."""
    own: Parsed | None = None
    unreadable = False
    if placed is None and runtime.has_journal(INSTANCE_JOURNAL):
        try:
            own = runtime.read_journal(INSTANCE_JOURNAL)
        except JournalCopyError:
            unreadable = True       # the identity service reads it itself, and says what is wrong with it
    if own is not None:
        _refuse_another_history(store, view, own, realm, realm_id)
    head = store.head(INSTANCE)
    if head is None or head["seq"] == 0:
        return None
    place = (head["seq"], head["hash"])
    held = holds(placed, place) if placed is not None else own is not None and own.hashes.get(place[0]) == place[1]
    if held:
        return head
    if store.loss_accepted(*place):
        out(f"Instance journal entry {head['seq']} was already accepted as lost, so it isn't checked.")
        return None
    if unreadable:
        return head
    if own is not None and _newest_copy_holds(store, place):
        message = (f"The newest copy of the instance journal holds entry {head['seq']}, the newest one recorded, but "
                   f"it can't be put down: this box's own instance journal has entries the copy lacks, and replacing "
                   f"it would lose them. Going on keeps this box's journal, without the entries only the copy holds.")
    else:
        message = (f"Neither this box nor its newest copy has an instance journal with entry {head['seq']}, the "
                   f"newest one recorded.")
    out(message)
    out(instance_loss(head))
    accept(message, "to go on without that record", f"Nothing was restored. {health_keeps(realm)}")
    return None


def _newest_copy_holds(store: Store, place: tuple[int, str]) -> bool:
    copy = newest_journal(store, INSTANCE)
    if copy is None:
        return False
    fd = checked_plain(store, *copy)
    try:
        return holds(fd, place)
    finally:
        os.close(fd)


def _refuse_another_history(store: Store, view: View, own: Parsed, realm: str, realm_id: str) -> None:
    """Refused when this box's journal stays, doesn't name the realm, and a copy (the box's
    newest, or the off-box one, which isn't fetched when it is no longer) isn't part of it."""
    if own.last_seq == 0 or realm_id in own.realm_ids:
        return
    newest = newest_journal(store, INSTANCE)
    copies = [newest[1]] if newest is not None else []
    if INSTANCE in view.journals:
        copies.append(view.journals[INSTANCE].record)
    other = next((c for c in copies if c["last_seq"] and own.hashes.get(c["last_seq"]) != c["last_hash"]), None)
    if other is None:
        return
    raise Refused(f"This box's instance journal doesn't name the realm in this snapshot ({realm}, {realm_id}). It has "
                  f"{own.last_seq} entries of its own, from realms created or retired on this box, so the kept copy "
                  f"(to entry {other['last_seq']}) can't be put down in its place. The identity service only knows "
                  f"the realms its instance journal names, so it could never finish this restore. Nothing was "
                  f"restored.", f"If this box was rebuilt, {START_OVER}.")
