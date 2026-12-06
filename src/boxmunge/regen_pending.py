# SPDX-License-Identifier: Apache-2.0
"""Projects an upgrade apply could not regenerate, in root-only upgrade-root/.

The apply skips a project whose lock stays held (upgrade_exclusions): its
compose.boxmunge.yml stays as an older release wrote it, and this release's
start checks can refuse that overlay the next time its containers start (a
daemon restart by the Docker patch, say). The apply records each such
project here, {project: {"release": ..., "at": ...}}, root's alone, so a
project's hook cannot plant an entry (which would hold the Docker patch
back).

An entry is no longer counted once the project's overlay carries the
running release's stamp (overlay_stamp): its next regeneration, by root or
by deploy, writes it. The entry stays in the file until the next apply
rewrites the record. A hook running as deploy can write that stamp too and
so end an entry; that gains it nothing it could not do by redeploying, and
the start checks still judge the overlay itself. `health`
(`overlay-regen`) warns for every entry counted; the Docker patch waits
only for those whose overlay is below this release's generation
(`blocking`), so a release whose rules did not change never holds it.
"""
from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from boxmunge.overlay_stamp import GENERATION, Stamp, read_stamp, running_release
from boxmunge.paths import BoxPaths
from boxmunge.root_record import RecordError, read_json, write_json

__all__ = ["RecordError", "blocking", "pending", "record"]

_WHAT = "the pending-regeneration record"


def _entries(paths: BoxPaths) -> dict[str, dict[str, Any]]:
    doc = read_json(paths, paths.regen_pending, _WHAT)
    bad = sorted(n for n, e in doc.items()
                 if not isinstance(e, dict) or not isinstance(e.get("release"), str))
    if bad:
        raise RecordError(f"{paths.regen_pending}: entries without a release: "
                          f"{', '.join(bad)}; repair or remove the file")
    return doc


def _stamp(paths: BoxPaths, project: str) -> Stamp | None | OSError:
    try:
        return read_stamp(paths, project)
    except OSError as e:
        return e


def _regenerated(paths: BoxPaths, project: str) -> bool:
    """Whether the project is gone, or its overlay was written by the running
    release. An overlay that cannot be read safely proves nothing."""
    if not paths.project_dir(project).is_dir():
        return True
    stamp = _stamp(paths, project)
    return isinstance(stamp, Stamp) and stamp.release == running_release()


def pending(paths: BoxPaths) -> dict[str, str]:
    """{project: the release it was not regenerated for} for each entry
    still counted. Raises RecordError, or PermissionError run as deploy."""
    return {name: entry["release"] for name, entry in sorted(_entries(paths).items())
            if not _regenerated(paths, name)}


def blocking(paths: BoxPaths) -> dict[str, str]:
    """The pending projects whose overlay is below this release's generation:
    those a start under this release's checks can refuse. One with no
    overlay, or one that cannot be read, is `health`'s to report."""
    found = {}
    for name, release in pending(paths).items():
        stamp = _stamp(paths, name)
        if isinstance(stamp, Stamp) and stamp.generation < GENERATION:
            found[name] = release
    return found


def record(paths: BoxPaths, names: Iterable[str]) -> None:
    """Record `names` as not regenerated for the running release, keeping
    the earlier entries still counted. Only the apply writes the record,
    under the upgrade's lock."""
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    standing = {n: e for n, e in _entries(paths).items() if not _regenerated(paths, n)}
    write_json(paths, paths.regen_pending, {
        **standing, **{n: {"release": running_release(), "at": now} for n in names}}, _WHAT)
