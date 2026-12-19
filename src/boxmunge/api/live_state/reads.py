# SPDX-License-Identifier: Apache-2.0
"""How an action handler reads a live-state section, and the two result
fields every such answer carries."""
from __future__ import annotations

from typing import Any

from boxmunge.api import live_state
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import NULLABLE_STRING
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP
from boxmunge.paths import BoxPaths

LIVE_FIELDS: dict[str, Any] = {
    "collected_at": {**NULLABLE_TIMESTAMP,
                     "description": "When apid's live state last confirmed this answer against "
                                    "the files it watches; present only when it came from there."},
    "stale": {**NULLABLE_STRING,
              "description": "Null when current; otherwise why this answer may be out of date."},
}
LIVE_OPTIONAL = tuple(LIVE_FIELDS)


def cached_read(paths: BoxPaths, name: str, *, fresh: bool = False) -> dict[str, Any] | None:
    """The section from the box's live state (a copy for this caller), or
    None where no collector runs: the handler then computes it live."""
    state = live_state.get(paths)
    if state is None:
        return None
    from boxmunge.api.live_state.collector import Unavailable
    try:
        return state.fresh_health() if fresh else state.read(name)
    except Unavailable as e:
        raise ActionError(ErrorCode.UNAVAILABLE, str(e)) from e
