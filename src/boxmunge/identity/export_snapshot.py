# SPDX-License-Identifier: Apache-2.0
"""`export.snapshot` of one realm, with what the owner is told when it can't be had."""
from __future__ import annotations

import time

from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.backup_state import CollectError

SETTLING = "store_settling"     # the one refusal worth repeating: the store was being written to
SETTLE_TRIES = 3                # after the first call
SETTLE_PAUSE = 10.0

sleep = time.sleep              # tests replace it


class ExportRefused(CollectError):
    """The realm's data can't be snapshotted now, and calling again at once won't help."""


def _whole_volume(realm: str) -> str:
    return (f"Until then, back up the whole identity data volume (with the identity service stopped) to have a copy "
            f"of realm {realm}.")


_WHY = {
    "store_too_large": lambda realm: (
        f"Realm {realm}'s data is over 4 GiB, the most a snapshot can hold, so it can't be snapshotted. Trying again "
        f"won't help: its sign-in history is kept for good. Back up the whole identity data volume (with the "
        f"identity service stopped) to have a copy of realm {realm}."),
    "export_too_slow": lambda realm: (
        f"Copying realm {realm}'s data took longer than the identity service allows, so there is no snapshot of it. "
        f"The disk that holds the identity data is too slow or too busy: use a faster disk, or try again when less "
        f"runs on it. {_whole_volume(realm)}"),
    SETTLING: lambda realm: (
        f"Realm {realm}'s data was still being written to after {SETTLE_TRIES + 1} tries, so there is no snapshot of "
        f"it. Try again in a few minutes; if it stays so, boxmunge health and docker logs boxmunge-idp-admin (needs "
        f"root) say more."),
}


def take(idp: AdminClient, realm: str) -> dict:
    """The op's result. Raises ExportRefused for the reasons above; any other refusal as it is."""
    tries = 0
    while True:
        try:
            return idp.call("export.snapshot", {"realm": realm})
        except IdentityRefusal as exc:
            if exc.code == SETTLING and tries < SETTLE_TRIES:
                tries += 1
                sleep(SETTLE_PAUSE)
                continue
            if exc.code not in _WHY:
                raise
            raise ExportRefused(_WHY[exc.code](realm)) from exc
