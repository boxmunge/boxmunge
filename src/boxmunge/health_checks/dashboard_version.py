# SPDX-License-Identifier: Apache-2.0
"""Health check: the platform dashboard runs the running release's version."""
from boxmunge import ui_enable
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.root_record import RecordError

NAME = "dashboard-version"


def check_dashboard_version(paths):
    from boxmunge.starter_update import read_record
    pin = ui_enable.DASHBOARD_STARTER_PIN
    if pin is None:
        return HealthCheck(NAME, "ok", "development build: no published dashboard to follow.")
    existing = ui_enable.existing_starter(paths, pin)
    if existing is None:
        return HealthCheck(NAME, "ok", "No dashboard published by boxmunge is installed.")
    if ui_enable.is_current(existing, pin):
        return HealthCheck(NAME, "ok", f"Dashboard {existing['name']} runs this release's version ({pin.version}).")
    have = existing["release"].get("version") or "unknown"
    gap = (f"Dashboard {existing['name']} is at {have} and this release ships {pin.version}"
           if existing["phase"] == "active" else
           f"Dashboard {existing['name']}'s update to {have} did not finish")
    try:
        record = read_record(paths)
    except PermissionError:
        return HealthCheck(NAME, "warn", f"{gap}. boxmunge retries the update automatically, at most "
                           "hourly; the operational log (dashboard-update) names the last attempt's reason.")
    except RecordError as exc:
        return HealthCheck(NAME, "warn", f"{gap}. The record of the last attempt cannot be read ({exc}); "
                           "the next health tick retries the update automatically and rewrites it.")
    if record and record["version"] == pin.version:
        return HealthCheck(NAME, "warn", f"{gap}. The last automatic update failed: {record['why']}. "
                           f"boxmunge retries it automatically at the first health tick after "
                           f"{record['next'][:16].replace('T', ' ')} UTC; nothing needs running by hand.")
    return HealthCheck(NAME, "warn", f"{gap}. boxmunge updates it automatically at the next health tick "
                       "(every 5 minutes) once any upgrade probation has finished.")
