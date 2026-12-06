# SPDX-License-Identifier: Apache-2.0
"""The stamp on a project's generated compose.boxmunge.yml: which overlay
rules wrote it, and which release.

compose.prepare_compose_override writes it as the overlay's first line, a
YAML comment that Compose and every parser ignore. An overlay without one
was written before 0.12.1 (generation 0).

GENERATION goes up whenever the overlay a release writes changes so that an
older one no longer passes this release's start checks (proxy_names's
gw_priority rule, say). `health` (`overlay-regen`) warns for an overlay
below it; regen_pending tells a regeneration by the running release from a
write by an older one still running.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.project_yaml import PROJECT_YAML_LIMIT_BYTES
from boxmunge.version import get_release_semver

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

GENERATION = 1
_LINE = re.compile(r"# boxmunge overlay generation (\d+), written by (\S+)\s")


@dataclass(frozen=True)
class Stamp:
    generation: int
    release: str | None   # None: written before overlays were stamped


def running_release() -> str:
    return get_release_semver()


def stamp_line() -> str:
    return (f"# boxmunge overlay generation {GENERATION}, written by {running_release()} "
            f"(generated: a redeploy rewrites it)\n")


def without_stamp(text: str) -> str:
    """The overlay's content without its stamp line, to compare with a render."""
    return text.split("\n", 1)[1] if _LINE.match(text) else text


def read_stamp(paths: BoxPaths, project: str) -> Stamp | None:
    """The stamp of `project`'s overlay; None when it has none at all.
    Raises OSError for one that cannot be read safely (deploy can put
    anything at the name)."""
    text = read_text_nofollow_or_none(paths.project_compose_override(project),
                                      limit=PROJECT_YAML_LIMIT_BYTES)
    if text is None:
        return None
    found = _LINE.match(text)
    if found is None:
        return Stamp(0, None)
    return Stamp(int(found.group(1)), found.group(2))
