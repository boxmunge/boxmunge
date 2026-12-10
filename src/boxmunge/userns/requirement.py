# SPDX-License-Identifier: Apache-2.0
"""New UI facilities wait until the remapping rollback window closes."""
from datetime import datetime, timedelta, timezone

from boxmunge.userns.journal import State, finish_hint, load_journal, state
from boxmunge.userns.offset import RemapError, required_offset


def require_remap_committed(paths):
    """Refuse new setup during a soak, preserving its rollback window."""
    required_offset(paths)
    journal = load_journal(paths)
    if journal is None or journal.fresh_install or state(journal) == State.COMMITTED:
        return
    if state(journal) == State.APPLIED:
        try:
            applied = datetime.fromisoformat(journal.applied_at or "")
            if applied.tzinfo is None:
                raise ValueError("missing timezone")
            deadline = (applied + timedelta(hours=48)).astimezone(timezone.utc).isoformat()
        except ValueError as exc:
            raise RemapError("Cannot determine when the remapping soak ends. Inspect userns check "
                             "over SSH before installing plugins, enabling the UI or provisioning app keys.") from exc
        raise RemapError("The userns migration is soaking. Plugins, UI setup and app keys can be "
                         f"enabled after {deadline}, automatic commit if healthy. "
                         "Wait for the commit and check health over SSH.")
    raise RemapError("Wait for the userns migration to commit before installing plugins, enabling "
                     "the UI or provisioning app keys: "
                     + finish_hint(journal, "sudo /opt/boxmunge/bin/boxmunge-upgrade ") + ".")
