# SPDX-License-Identifier: Apache-2.0
"""Report appearance state without treating operator damage as a release defect."""
import os
from boxmunge.api.appearance import AppearanceUnreadable, CustomThemeUnreadable, warning
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.state import StateError


def check_appearance(paths, *, for_doctor=False):
    try:
        detail = warning(paths)
    except (AppearanceUnreadable, CustomThemeUnreadable, OSError, ValueError, StateError) as exc:
        if isinstance(exc, PermissionError) and os.geteuid() != 0:
            raise  # health's guarded runner reports this caller's check as SKIP
        status = 'warn' if isinstance(exc, AppearanceUnreadable) and not for_doctor else 'error'
        return HealthCheck(name='appearance', status=status, detail=str(exc))
    return HealthCheck(name='appearance', status='warn' if detail else 'ok',
                       detail=detail or 'Box appearance uses a supported theme and mode.')
