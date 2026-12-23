# SPDX-License-Identifier: Apache-2.0
"""The flush before a realm restore stops the identity service (contract v2 §9.2).

Revocations are staged in the realm's store and then appended to its journal.
A restore replaces the store, so anything still staged would go with it:
`journal.export` appends what is staged, and `health` then says what is left.
"""
from __future__ import annotations

import time

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.root_dir import RootDir

SETTLE_SECONDS = 10     # the realm still serves, so a new line can be staged for a moment


class CopiesNotCleared(Exception):
    """The journal copies the flush exported could not be deleted."""


def _pending(idp: AdminClient, realm: str) -> int | None:
    for row in idp.call("health", {})["realms"]:
        if row["realm"] == realm:
            return row["journal_pending"]
    return 0        # not on this box (a rebuilt one): no store to lose anything from


def flush(paths, idp: AdminClient, realm: str, *, sleep=time.sleep,
          clock=time.monotonic) -> tuple[int | None, str | None]:
    """(entries of `realm` still staged after a flush, None when the service can't tell;
    why the flush was refused, if it was). The copies the flush writes are removed: the
    journals stay on the box, and the shipping tick exports them again."""
    try:
        files = idp.call("journal.export", {})["files"]
    except IdentityRefusal as exc:
        return _pending(idp, realm), str(exc)       # nothing was flushed, so there is nothing to wait for
    export = RootDir(host_paths.export_dir(paths), private=False)
    try:
        for f in files:
            export.remove_name(f["file"], missing_ok=True)
    except OSError as exc:
        raise CopiesNotCleared(str(exc)) from exc
    deadline = clock() + SETTLE_SECONDS
    while (left := _pending(idp, realm)) and clock() < deadline:
        sleep(1)
    return left, None
