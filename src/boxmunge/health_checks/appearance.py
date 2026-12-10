# SPDX-License-Identifier: Apache-2.0
"""Report a stored theme that is no longer shipped, without rewriting it."""
from boxmunge.api.appearance import warning
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.state import StateError


def check_appearance(paths):
    try:
        detail = warning(paths)
    except (OSError, ValueError, StateError) as exc:
        return HealthCheck(name='appearance', status='warn', detail=str(exc))
    return HealthCheck(name='appearance', status='warn' if detail else 'ok',
                       detail=detail or 'Box appearance uses a supported theme and mode.')
