# SPDX-License-Identifier: Apache-2.0
"""After a retire: the instance journal, which now holds the realm's tombstone, goes off the box.

A restore on a rebuilt box needs an instance journal that holds every
tombstone, or a retired realm comes back. So a retire keeps the head the
identity service answered with (contract 2.4) and runs the journal shipping
at once instead of waiting for its next five-minute run. The realm is
already retired by then: whatever goes wrong here is a warning, never a
failed retire.
"""
from __future__ import annotations

import subprocess

from boxmunge.identity.backup_store import AgeCipher, BackupsBusy, Store
from boxmunge.identity.root_dir import RootDirError

HEAD_WAIT = 30      # seconds: a shipping run usually lasts a few


def keep_head(paths, head: dict, at: str) -> list[str]:
    """Keep the tombstone's `instance_journal_head`; warnings."""
    store = Store(paths, AgeCipher(paths))
    try:
        with store.lock(HEAD_WAIT, "keeping the instance journal head"):
            store.raise_instance_head(head["seq"], head["hash"], at)
    except (BackupsBusy, RootDirError, OSError) as exc:
        return [f"WARNING: The instance journal's place could not be recorded: {exc} The next journal copy "
                f"records it."]
    return []


def ship_now(paths) -> list[str]:
    """Run the journal shipping once while other realms are still live (the last realm's
    retire ships before it stops the service); what happened, in words."""
    from boxmunge.identity import realms, service
    from boxmunge.identity.journal_ship import read_state
    data = realms.load(paths)
    if data is None or all(e["state"] == "retired" for e in data["realms"].values()):
        return []
    later = "The five-minute shipping run tries again by itself."
    try:
        failed = service.systemctl("start", service.JOURNAL_UNIT) != 0
        skipped = not failed and read_state(Store(paths, AgeCipher(paths)))["skipped_since"]
    except (subprocess.SubprocessError, RootDirError, OSError) as exc:
        return [f"WARNING: The journal that records this retirement was not copied yet: {exc}. {later}"]
    if failed:
        return [f"WARNING: The journal that records this retirement was not fully copied: journalctl -u "
                f"{service.JOURNAL_UNIT} says why. {later}"]
    if skipped:
        return [f"WARNING: The journal that records this retirement was not copied yet: another identity backup "
                f"step is running. {later}"]
    return ["Copied the journal that records this retirement."]
