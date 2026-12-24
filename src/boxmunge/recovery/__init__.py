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
    """The run is over before a pass. `cause` is a fixed word for the reason."""

    def __init__(self, outcome: str, cause: str, reason: str) -> None:
        super().__init__(reason)
        self.outcome, self.cause, self.reason = outcome, cause, reason


class Crashed(Exception):
    """A run ended by an error nothing here expects. It names that error's
    type, carries its traceback and holds its text without the values the
    copy was given; it is raised `from None`, so the first is not shown."""


def could_not_run(cause: str, reason: object) -> Ended:
    return Ended(COULD_NOT_RUN, cause, str(reason))
