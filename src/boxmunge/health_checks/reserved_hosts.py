# SPDX-License-Identifier: Apache-2.0
"""Warn when a project already serves the UI sign-in host or a plugin's UI host."""
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.reserved_hosts import ReservedHostsUnreadable, describe, existing_claims


def check_reserved_hosts(paths):
    try:
        found = existing_claims(paths)
    except ReservedHostsUnreadable as e:
        return HealthCheck(name="reserved-hosts", status="error", detail=f"{e}. Inspect it over SSH.")
    if not found:
        return HealthCheck(name="reserved-hosts", status="ok",
                           detail="No project serves the UI sign-in host or a plugin's UI host.")
    return HealthCheck(name="reserved-hosts", status="warn", detail="; ".join(
        describe(project, host, holder) for project, host, holder in found)
        + ". Until then, that project's next deploy is refused.")
