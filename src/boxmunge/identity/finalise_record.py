# SPDX-License-Identifier: Apache-2.0
"""The arguments a restore finalises with, kept until the restore has finished.

The identity service records the arguments of a finalise that was interrupted, and goes on
with it only when it is called with the same ones (contract v2 §9.3). The same restore run
again may work out others: the journal head moved, or the owner had accepted something. So
each set is on the disk before it is sent, in `finalise-<realm>.json` in the backup store.

More than one set can be the one the service recorded, because the box may stop between the
write and the service's own record. A set goes from the list only once it can't be that one:
- the service refused it at `/args`: another one is recorded (`not_recorded`);
- the service refused a later set over the journal: it compares the arguments first, so that
  later set is the recorded one, or none is (`only`);
- the restore has finished (`forget`).
The sets of other snapshots stay until then too: placing a snapshot doesn't end the open
finalise by itself, the next finalise does.

`expected_instance_head` is not kept. The service neither records nor compares it, and an
earlier one, or the owner's going on without it, could hide an entry lost since.

The file is there from the moment a snapshot is placed until the whole restore has finished,
with no set in it at first. So it also says that a realm awaiting finalise waits for the
owner's restore (`unfinished`): the service puts a realm in that state for damaged data too.
And it outlasts the finalise itself, which ends every member app's OIDC secret: a restore that
stops before it has delivered the new ones is still named by health, though the realm serves.

A file that can't be read or written never stops a restore; it is said, and the restore goes
on with what it knows itself.
"""
from __future__ import annotations

import re
from collections.abc import Callable

from boxmunge.identity.backup_store import SNAPSHOT_FILE, Store
from boxmunge.identity.root_dir import RootDir, RootDirError

INSTANCE_ARG = "expected_instance_head"
_FILE = re.compile(r"finalise-(.+)\.json")
_HASH = re.compile(r"[0-9a-f]{64}")


def file_name(realm: str) -> str:
    return f"finalise-{realm}.json"


def _args_ok(args: object, realm: str) -> bool:
    """Exactly what `finalise` sends: these are sent again as they are, so nothing is ignored."""
    if not isinstance(args, dict) or args.get("realm") != realm or not set(args) <= {
            "realm", "expected_journal_head", "accept_journal_gap", "replay_until_seq"}:
        return False
    head, cut = args.get("expected_journal_head", {"seq": 0, "hash": "0" * 64}), args.get("replay_until_seq", 1)
    return (isinstance(head, dict) and set(head) == {"seq", "hash"} and type(head["seq"]) is int and head["seq"] >= 0
            and isinstance(head["hash"], str) and bool(_HASH.fullmatch(head["hash"]))
            and args.get("accept_journal_gap", True) is True and type(cut) is int and cut >= 1)


class SentArgs:
    """The kept sets of `realm`, newest first, for a restore of `snapshot` (its file name, which
    no other snapshot has). The caller holds the realm lock and the store lock."""

    def __init__(self, store: Store, realm: str, snapshot: str, out: Callable[[str], None]):
        self.store, self.realm, self.snapshot, self.out = store, realm, snapshot, out
        self.path = store.root.path / file_name(realm)
        self.unreadable = self._unwritable = False
        self.sets: list[dict] = []
        try:
            self.sets = self._load()
        except (OSError, RootDirError) as exc:
            self.unreadable = True
            out(f"WARNING: The answers given to an earlier, interrupted restore of realm {realm} can't be read, so "
                f"this one can't go on with them ({exc}).")

    def _load(self) -> list[dict]:
        sent = self.store.read_json(file_name(self.realm), {"sent": []})["sent"]
        if not isinstance(sent, list) or not all(
                isinstance(s, dict) and isinstance(s.get("snapshot"), str) and SNAPSHOT_FILE.fullmatch(s["snapshot"])
                and _args_ok(s.get("args"), self.realm) for s in sent):
            raise RootDirError(f"{self.path} is not a record this release wrote")
        return [{"snapshot": s["snapshot"], "args": s["args"]} for s in sent]

    def _entry(self, args: dict) -> dict:
        return {"snapshot": self.snapshot, "args": {k: v for k, v in args.items() if k != INSTANCE_ARG}}

    def sending(self, args: dict) -> None:
        """`args` are about to be sent: on the disk, as the newest set, before they are."""
        entry = self._entry(args)
        self.sets = [entry, *(s for s in self.sets if s != entry)]
        self._keep()

    def _keep(self) -> None:
        try:
            self.store.write_json(file_name(self.realm), {"sent": self.sets})
        except (OSError, RootDirError) as exc:
            if not self._unwritable:
                self.out(f"WARNING: This restore's answers could not be kept in {self.path} ({exc}). If it is "
                         f"interrupted, the same restore may not be able to go on where it stopped.")
            self._unwritable = True

    def not_recorded(self, args: dict) -> None:
        self.sets = [s for s in self.sets if s != self._entry(args)]
        self._keep()

    def only(self, args: dict) -> None:
        self.sets = [self._entry(args)]

    def _of_this_snapshot(self) -> list[dict]:
        return [s["args"] for s in self.sets if s["snapshot"] == self.snapshot]

    def newest(self, cut: int | None) -> dict | None:
        """The newest kept set of this snapshot with the --incident-cut `cut`."""
        return next((dict(a) for a in self._of_this_snapshot() if a.get("replay_until_seq") == cut), None)

    def cuts(self) -> list[int | None]:
        """The --incident-cut (None: without one) of each kept set of this snapshot, newest first."""
        return [a.get("replay_until_seq") for a in self._of_this_snapshot()]


def mark_placed(store: Store, realm: str, out: Callable[[str], None]) -> None:
    """A snapshot of `realm` is placed: its restore is unfinished until `forget`."""
    try:
        if not store.root.has(file_name(realm)):
            store.write_json(file_name(realm), {"sent": []})
    except (OSError, RootDirError) as exc:
        out(f"WARNING: {store.root.path / file_name(realm)} could not be written ({exc}). If this restore is "
            f"interrupted, boxmunge health can't tell that the realm waits for it.")


def unfinished(root: RootDir) -> set[str]:
    """The realms with a snapshot placed whose restore has not finished; `root` is the backup store's directory."""
    return {found[1] for name in root.names() if (found := _FILE.fullmatch(name))}


def forget(store: Store, realm: str) -> list[str]:
    """The restore of `realm` has finished, or the realm is retired: remove what it kept. A
    warning when that fails."""
    try:
        if store.root.exists():
            store.root.remove_name(file_name(realm), missing_ok=True)
    except (OSError, RootDirError) as exc:
        return [f"WARNING: {store.root.path / file_name(realm)} is no longer needed but could not be removed ({exc}). "
                f"While it is there, boxmunge health takes realm {realm} for one with an unfinished restore. Remove "
                f"it as root."]
    return []
