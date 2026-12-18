# SPDX-License-Identifier: Apache-2.0
"""Report stale and expiring status screens without exposing their secrets."""
import os
import time

from boxmunge import ui_config
from boxmunge.api.wall_sessions import WallSessions, DAY
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.state import StateError


def check_walls(paths):
    if not ui_config.configured(paths):
        return HealthCheck('ui-walls', 'skip', 'UI is not set up')
    if os.geteuid() != 0:
        return HealthCheck('ui-walls', 'skip', 'needs root; `sudo boxmunge-server health` checks it')
    try:
        records = WallSessions.live(paths).listing()
        now = int(time.time())
        details, warnings = [], []
        for record in records:
            ago = max(0, now-record['seen'])
            details.append(f"{record['label']}, seen {ago} s ago")
            if ago >= DAY:
                warnings.append(f"{record['label']}: not seen for 24 h; check the screen's power and connection")
            if record['expires']-now <= 3*DAY:
                warnings.append(f"{record['label']}: expires within 3 days; extend it from the dashboard or ui walls extend")
        return HealthCheck('ui-walls', 'warn' if warnings else 'ok',
                           '; '.join(details+warnings) or 'No status screens.')
    except (StateError, OSError, ValueError) as exc:
        return HealthCheck('ui-walls', 'error', f'Cannot read {paths.config / "ui-state/ui-walls.json"}: {str(exc).rstrip(".")}. Run ui walls list as root.')
