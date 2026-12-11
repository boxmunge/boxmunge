# SPDX-License-Identifier: Apache-2.0
"""Warn when a project already serves the UI sign-in host or a plugin's UI host.

Every problem here is a warning, never an error: an error would roll back a
release in upgrade probation, and the project keeps working. Deploys refuse
the host (and refuse while the records cannot be read) regardless."""
from boxmunge.caddy_site_guard import problems as site_file_claims
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.domain_index import collect, unreadable_projects
from boxmunge.reserved_hosts import ReservedHostsUnreadable, describe, existing_claims, held


def check_reserved_hosts(paths):
    try:
        if not held(paths):
            return HealthCheck(name="reserved-hosts", status="ok",
                               detail="No UI sign-in host or plugin UI host is set up; nothing is reserved.")
        index = collect(paths)
        found = existing_claims(paths, index)
    except ReservedHostsUnreadable as e:
        return HealthCheck(name="reserved-hosts", status="warn",
                           detail=f"{e}. Inspect it over SSH; deploys are refused until it can be read.")
    unknown = unreadable_projects(index)
    details = [describe(project, host, holder) for project, host, holder in found]
    if found:
        details[-1] += ". Until then, that project's next deploy is refused"
    try:
        files = site_file_claims(paths)
    except Exception as e:  # warn-only, as every problem here
        files = [(None, f"they could not be checked ({type(e).__name__}: {e})")]
    if files:
        details.append("the site files in caddy/sites (deploy's) name a reserved host, which Caddy "
                       "would answer before the UI's own sites, or could not be checked, and every "
                       "Caddy reload is refused until that is fixed: "
                       + "; ".join(why for _, why in files))
    if unknown:
        details.append(f"the domains of {', '.join(unknown)} could not all be read, so they were not "
                       f"checked; run domains over SSH")
    if not details:
        return HealthCheck(name="reserved-hosts", status="ok",
                           detail="No project serves the UI sign-in host or a plugin's UI host.")
    return HealthCheck(name="reserved-hosts", status="warn", detail="; ".join(details) + ".")
