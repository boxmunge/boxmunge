# SPDX-License-Identifier: Apache-2.0
"""New UI facilities wait until the remapping rollback window closes."""
from datetime import datetime, timezone

from boxmunge.userns.journal import JournalError, State, finish_hint, load_journal, state
from boxmunge.userns.offset import RemapError, remap_offset, required_offset

UNREMAPPED_CLEANUP = ("Note: this box is not remapped (every remap source agrees); existing "
                      "plugins are changed with their unshifted ids.")


def existing_plugin_offset(paths) -> int:
    """The offset for changing or removing plugins that already exist.

    New setup needs required_offset. Removing what an unremapped box already
    has must still work, or nothing could clear the way to the migration: a
    box with no migration (or one rolled back) whose record, daemon.json and
    running daemon all agree it is not remapped uses offset 0.
    """
    try:
        return required_offset(paths)
    except RemapError as refused:
        try:
            unmigrated = state(load_journal(paths)) in (State.NONE, State.ROLLED_BACK)
        except (JournalError, OSError):
            raise refused from None
        if unmigrated and remap_offset(paths) == 0:
            return 0
        raise


def _now() -> datetime:
    return datetime.now(timezone.utc)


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
            from boxmunge.userns.soak_ledger import commit_due
            deadline = commit_due(paths, journal.applied_at, applied).astimezone(timezone.utc)
        except ValueError as exc:
            raise RemapError("Cannot determine when the remapping soak ends. Inspect userns check "
                             "over SSH before installing plugins, enabling the UI or provisioning app keys.") from exc
        if _now() < deadline:
            raise RemapError("The userns migration is soaking. Plugins, UI setup and app keys can be "
                             f"enabled after {deadline.isoformat()}, automatic commit if healthy. "
                             "Wait for the commit and check health over SSH.")
        raise RemapError(f"The userns soak ended at {deadline.isoformat()}, but the migration is not "
                         "committed yet. Plugins, UI setup and app keys wait for the commit. Health's "
                         "docker-userns row names what holds back the automatic commit; to commit by "
                         "hand, run: sudo /opt/boxmunge/bin/boxmunge-upgrade userns-commit")
    raise RemapError("Wait for the userns migration to commit before installing plugins, enabling "
                     "the UI or provisioning app keys: "
                     + finish_hint(journal, "sudo /opt/boxmunge/bin/boxmunge-upgrade ") + ".")
