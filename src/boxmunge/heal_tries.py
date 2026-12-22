# SPDX-License-Identifier: Apache-2.0
"""Bounded tries for root's self-heals (the pattern worker_heal began).

Consecutive failed heals are counted in a record in upgrade-root/ (root's
alone), scoped to the running release: an upgrade gives a heal a fresh set of
tries. After MAX_TRIES failures in a row root stops trying, and the health row
for the fault turns into a plain request to look at it."""
from __future__ import annotations

from boxmunge.root_record import read_json, write_json
from boxmunge.version import get_release_semver

MAX_TRIES = 3


class Tries:
    def __init__(self, filename: str, what: str):
        self._filename, self._what = filename, what

    def _path(self, paths):
        return paths.upgrade_root / self._filename

    def failures(self, paths) -> int:
        """Consecutive failed heals under this release. Raises PermissionError
        for a caller that is not root."""
        doc = read_json(paths, self._path(paths), self._what)
        return int(doc.get("failures", 0)) if doc.get("release") == get_release_semver() else 0

    def gave_up(self, paths) -> bool:
        return self.failures(paths) >= MAX_TRIES

    def record(self, paths, count: int) -> None:
        write_json(paths, self._path(paths), {"failures": count, "release": get_release_semver()}, self._what)
