# SPDX-License-Identifier: Apache-2.0
"""Health check: the platform dashboard runs the running release's version."""
from datetime import timezone

from boxmunge import ui_enable
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.root_record import RecordError

NAME = "dashboard-version"


def check_dashboard_version(paths):
    from boxmunge.starter_update import AFTER_PROBATION, read_record
    pin = ui_enable.DASHBOARD_STARTER_PIN
    if pin is None:
        return HealthCheck(NAME, "ok", "development build: no published dashboard to follow.")
    existing = ui_enable.existing_starter(paths, pin)
    if existing is None:
        return HealthCheck(NAME, "ok", "No dashboard published by boxmunge is installed.")
    if ui_enable.is_current(existing, pin):
        return HealthCheck(NAME, "ok", f"Dashboard {existing['name']} runs this release's version ({pin.version}).")
    have = existing["release"].get("version") or "unknown"
    running = existing["phase"] == "active"
    # A failed install is down already, so its retry does not wait for probation.
    wait = f" {AFTER_PROBATION}" if running else ""
    gap = (f"Dashboard {existing['name']} is at {have} and this release ships {pin.version}" if running else
           f"Dashboard {existing['name']} is down: its last install ({have}) did not finish, "
           f"and this release ships {pin.version}")
    try:
        record = read_record(paths)
    except PermissionError:
        return HealthCheck(NAME, "warn", f"{gap}. boxmunge retries the update automatically, at most "
                           f"hourly{wait}; the operational log (dashboard-update) names the last "
                           "attempt's reason.")
    except RecordError as exc:
        return HealthCheck(NAME, "warn", f"{gap}. The record of the last attempt cannot be read ({exc}); "
                           f"the next health tick{wait} retries the update automatically and rewrites it.")
    if record and record["version"] == pin.version:
        from boxmunge.starter_update import parse_utc
        at = parse_utc(record["next"]).astimezone(timezone.utc)
        return HealthCheck(NAME, "warn", f"{gap}. The last automatic update failed: {record['why']}. "
                           f"boxmunge retries it automatically at the first health tick after "
                           f"{at:%Y-%m-%d %H:%M} UTC{wait}; nothing needs running by hand.")
    return HealthCheck(NAME, "warn", f"{gap}. boxmunge updates it automatically at the next health tick "
                       f"(every 5 minutes){wait}.")
