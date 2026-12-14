# SPDX-License-Identifier: Apache-2.0
"""An operator-requested project scan uses the existing locked scan core."""
from boxmunge.api.actions._operate import operate_job
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import BOOLEAN, INTEGER, STRING, arr, obj


def _rescan(params, ctx):
    from boxmunge.commands.security_scan_core import scan_one_project_locked
    from boxmunge.cve.alerting import send_alerts
    from boxmunge.cve.fleet_lock import FleetLockBusy, fleet_lock
    from boxmunge.cve.kev import load_kev
    alerts = []
    if ctx.after_release is None:
        raise ActionError(ErrorCode.UNAVAILABLE, "Re-scan needs the job worker. Use security scan PROJECT over SSH.")
    try:
        # The worker already holds this project's lock. Never wait here for
        # a fleet run that may itself be waiting for that project lock.
        with fleet_lock(ctx.paths, wait=False):
            scan = scan_one_project_locked(ctx.paths, params["project"], kev=load_kev(ctx.paths), alerts=alerts)
    except FleetLockBusy as exc:
        raise ActionError(ErrorCode.BUSY, "A security scan is already running. Nothing was scanned; follow security status over SSH and request a new scan later.") from exc
    finally:
        if alerts:
            ctx.after_release(lambda: send_alerts(tuple(alerts), ctx.paths))
    return {"project": params["project"], "complete": not bool(scan.failed_images or scan.skipped_images or scan.unidentified or scan.record_error),
            "findings": len(scan.decisions), "warnings": list(scan.warnings)}


ACTIONS = (operate_job("project.rescan", "Re-scan this project's current images using the normal security checks.",
    params={}, result=obj({"project": STRING, "complete": BOOLEAN, "findings": INTEGER, "warnings": arr(STRING)}),
    handler=_rescan, cli="security"),)
