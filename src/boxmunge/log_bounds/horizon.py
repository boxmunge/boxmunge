# SPDX-License-Identifier: Apache-2.0
"""What `logging.max_age` means at one run: the hard ceiling (design H2).

The job runs daily against `cutoff`, max_age minus one day ago. Records are
kept in whole files, and a file is removed whole, so a run decides per file:

- By default (safe), a file goes once its NEWEST record is older than the
  cutoff: nothing younger than the limit is ever deleted. A file that spans
  the cutoff is kept, and its older lines linger until its newest record
  ages out, at most max_age after it was last written (`removable_on`).
- With `purge` (`retention-apply --purge-now`, one-shot, never the timer), a
  file goes once ANY record is older than the cutoff, younger lines with it.

So that a file spans about a day, and lines linger about a day past the
limit in steady state, a run first rotates an active file whose oldest record
is older than `rotate_before`: a day, or, for a max_age of one day, anything
at all. A file the run rotates is never removed by that run unless purging.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

DAY = timedelta(days=1)


@dataclass(frozen=True)
class Horizon:
    max_age: timedelta
    now: datetime            # timezone-aware
    purge: bool = False      # remove files that merely span the cutoff

    def __post_init__(self) -> None:
        if self.now.tzinfo is None:
            raise ValueError("Horizon.now must be timezone-aware")
        if self.max_age < DAY or self.max_age % DAY:
            raise ValueError("Horizon.max_age must be a whole number of days, at least one")

    @property
    def days(self) -> int:
        return self.max_age // DAY

    @property
    def cutoff(self) -> float:
        """Epoch seconds: a record older than this is removed now."""
        return (self.now - (self.max_age - DAY)).timestamp()

    @property
    def rotate_before(self) -> float:
        """Epoch seconds: an active file whose oldest record is older is rotated now."""
        return (self.now - (DAY if self.max_age >= 2 * DAY else timedelta(0))).timestamp()

    def removable_on(self, newest: float) -> float:
        """When a file whose newest record is `newest` passes the cutoff."""
        return newest + (self.max_age - DAY).total_seconds()

    def goes(self, first: float, newest: float) -> bool:
        """Whether a closed file holding records first..newest is removed now."""
        return (first if self.purge else newest) < self.cutoff

    def label(self) -> str:
        return f"{self.days}d"
