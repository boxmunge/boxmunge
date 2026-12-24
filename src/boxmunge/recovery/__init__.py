# SPDX-License-Identifier: Apache-2.0
"""Recovery rehearsals: a project's off-site backup restored into a separate
copy of the project, which nothing reaches and which reaches nothing, then
checked with the project's own smoke tests, recorded and removed.

A run ends in one of OUTCOMES. Only `passed` says the backup was restored;
`could_not_run` says nothing about the backup either way.
"""
from __future__ import annotations

PASSED = "passed"
FAILED = "failed"            # the backup did not restore, or the restored app did not check out
MISSING = "missing"          # the off-site copy that should be there is not
DEFERRED = "deferred"        # too little disk or memory now
SKIPPED = "skipped"          # not its moment (an upgrade), or nothing to rehearse
COULD_NOT_RUN = "could_not_run"
OUTCOMES = (PASSED, FAILED, MISSING, DEFERRED, SKIPPED, COULD_NOT_RUN)

SUFFIX = "-rehearsal"


class Ended(Exception):
    """The run is over before a pass. `cause` is a fixed word for the reason;
    `lasting` when the next run ends the same way unless the project changes."""

    def __init__(self, outcome: str, cause: str, reason: str, *, lasting: bool = False) -> None:
        super().__init__(reason)
        self.outcome, self.cause, self.reason, self.lasting = outcome, cause, reason, lasting


class UnknownSnapshot(Exception):
    """The snapshot asked for by name is not on the remote: the request is
    refused, and says nothing about the project's backups."""


class Crashed(Exception):
    """A run ended by an error nothing here expects. It names that error's
    type, carries its traceback and holds its text without the values the
    copy was given; it is raised `from None`, so the first is not shown."""


def could_not_run(cause: str, reason: object) -> Ended:
    return Ended(COULD_NOT_RUN, cause, str(reason))


def refused(reason: str) -> Ended:
    """No separate copy can be made of the project as its files and settings are."""
    return Ended(COULD_NOT_RUN, "isolation", reason, lasting=True)


def not_copied(source: object, e: OSError) -> Ended:
    """A file of the project's that a service reads could not be copied, with
    what its owner can do when it is another user's alone."""
    if not isinstance(e, PermissionError):
        return could_not_run("isolation", f"{source} could not be copied: {e}")
    return refused(
        f"{source} is another user's, and private to that user, so no copy of it can be made "
        f"({e}). No rehearsal of this project can run until that changes. A password, a key or "
        f"a file that holds one: give the app the value with `secrets set`. Only a file with "
        f"nothing secret in it: ship it in the bundle, readable by everyone. See Recovery "
        f"rehearsal in OPERATIONS.md")
