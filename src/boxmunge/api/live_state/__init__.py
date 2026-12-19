# SPDX-License-Identifier: Apache-2.0
"""apid's live state: one collector per served box, read by every caller.

Only a serving apid enables it (apid._serve). Anywhere else (the CLI, a
one-shot MCP call, tests that build an Invoker) `get` returns None and the
handlers compute live, exactly as before. See collector.LiveState.
"""
from __future__ import annotations

import threading
from typing import Any

from boxmunge.paths import BoxPaths

_STATES: dict[str, Any] = {}
_LOCK = threading.Lock()


def _key(paths: BoxPaths) -> str:
    return str(paths.root)


def enable(paths: BoxPaths, host: Any, result_schemas: Any) -> Any:
    """The box's collector, made on first call. Nothing runs until a read."""
    from boxmunge.api.live_state.collector import LiveState
    with _LOCK:
        state = _STATES.get(_key(paths))
        if state is None:
            state = _STATES[_key(paths)] = LiveState(paths, host, result_schemas)
        return state


def get(paths: BoxPaths) -> Any:
    """The enabled collector for this box, or None (compute live)."""
    with _LOCK:
        return _STATES.get(_key(paths))


def disable(paths: BoxPaths) -> None:
    """Stop and forget the box's collector (server shutdown, tests)."""
    with _LOCK:
        state = _STATES.pop(_key(paths), None)
    if state is not None:
        state.stop()
