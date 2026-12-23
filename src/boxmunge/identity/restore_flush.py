# SPDX-License-Identifier: Apache-2.0
"""The flush before a realm restore stops the identity service (contract v2 §9.2).

Revocations are staged in the realm's store and then appended to its journal.
A restore replaces the store, so anything still staged would go with it:
`journal.export` appends what is staged, and `health` then says what is left.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.root_dir import RootDir

SETTLE_SECONDS = 10     # the realm still serves, so a new line can be staged for a moment


class CopiesNotCleared(Exception):
    """The journal copies the flush exported could not be deleted."""


@dataclass(frozen=True)
class Flushed:
    left: int | None            # entries of the realm still staged; None when the service can't tell
    refused: str | None = None  # why the whole flush was refused
    unwritten: str | None = None    # why this realm's own entries weren't written, or its journal not read

    @property
    def nothing_lost(self) -> bool:
        """A refused flush with nothing staged loses nothing; a realm the export names always asks."""
        return self.left == 0 and self.unwritten is None


def _row(idp: AdminClient, realm: str) -> dict | None:
    return next((r for r in idp.call("health", {})["realms"] if r["realm"] == realm), None)


def _pending(row: dict | None) -> int | None:
    return 0 if row is None else row["journal_pending"]     # not on this box (a rebuilt one): nothing to lose


def _unwritten(result: dict, realm_id: str) -> str | None:
    """What the export says about this realm. `flush` and `not_copied` are new in contract
    2.3: an older service reports neither, and `journal_pending` alone decides."""
    for row in result.get("not_copied", []):
        if row["journal"] == realm_id:
            return f"{row['message']} {row['fix']}"
    for f in result["files"]:
        if f["journal"] == realm_id and f.get("flush", "done") != "done":
            return f.get("flush_message", f"flush {f['flush']}")
    return None


def flush(paths, idp: AdminClient, realm: str, *, sleep=time.sleep, clock=time.monotonic) -> Flushed:
    """Have the service write what is staged, then say what is left of `realm`. The copies the
    flush writes are removed: the journals stay on the box, and the shipping tick exports them again."""
    try:
        result = idp.call("journal.export", {})
    except IdentityRefusal as exc:
        return Flushed(_pending(_row(idp, realm)), refused=str(exc))   # nothing was flushed: no wait
    export = RootDir(host_paths.export_dir(paths), private=False)
    try:
        for f in result["files"]:
            export.remove_name(f["file"], missing_ok=True)
    except OSError as exc:
        raise CopiesNotCleared(str(exc)) from exc
    deadline = clock() + SETTLE_SECONDS
    row = _row(idp, realm)
    unwritten = _unwritten(result, row["realm_id"]) if row is not None else None
    while unwritten is None and _pending(row) and clock() < deadline:
        sleep(1)
        row = _row(idp, realm)
    return Flushed(_pending(row), unwritten=unwritten)
