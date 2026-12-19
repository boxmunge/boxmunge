# SPDX-License-Identifier: Apache-2.0
"""Health check: the dashboard's 24-hour claim window (ui_claim)."""
from boxmunge import ui_claim
from boxmunge.commands.health_cmd import HealthCheck

NAME = "dashboard-claim"


def check_dashboard_claim(paths):
    doc = ui_claim.read_for_health(paths)
    if doc is None:
        return HealthCheck(NAME, "ok", "No dashboard claim window is open.")
    if doc["state"] == ui_claim.CLAIMED:
        return HealthCheck(NAME, "ok", f"The dashboard was claimed by a passkey sign-in at "
                           f"{ui_claim.shown(doc['changed'])}; it stays on.")
    if doc["state"] == ui_claim.OPEN:
        return HealthCheck(NAME, "warn", f"The dashboard was switched on at {ui_claim.shown(doc['opened'])}. "
                           + ui_claim.open_text(doc))
    return HealthCheck(NAME, "warn", ui_claim.off_text(paths, doc))
