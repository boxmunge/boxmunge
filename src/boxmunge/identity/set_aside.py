# SPDX-License-Identifier: Apache-2.0
"""Bringing back realms the identity service set aside at start-up (contract v2 §6.23).

`realm.retry_start_up` lets every such realm go, and runs nothing: admin's next start does its
start-up work again. An image switch calls it before it stops the old admin, so the new image
tries each realm; the owner's `identity retry-start-up` calls it and restarts admin alone, which
leaves sign-in for the other realms running.
"""
from __future__ import annotations

from collections.abc import Callable

from boxmunge.identity import image_switch, maintenance, service
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.admin_starts import ADMIN, AdminStarts

WAITING = ("Waiting for the identity service: a restore, an image switch or a start of it is under way. This goes on "
           "once that is done.")
PAUSE = "Admin operations pause briefly; sign-in continues."


def retry(paths, idp: AdminClient, docker: service.Docker, progress: Callable[[str], None] = print) -> list[str]:
    """Let the set-aside realms go and restart admin; each realm's line afterwards. [] when none
    is set aside. Raises IdentityRefusal (`admin_starting`: nothing was changed) or ServiceError."""
    if maintenance.busy(paths):
        progress(WAITING)
    with maintenance.held(paths):
        if (stopped := maintenance.left_stopped(paths)) is not None:
            raise service.ServiceError(f"{stopped['why']} Fix: {stopped['fix']}")
        if not idp.call("realm.retry_start_up", {})["retried"]:
            return []
        progress(PAUSE)
        docker.stop(ADMIN)
        starts = AdminStarts(docker, paths)
        starts.through(lambda: service.start_admin(docker))
        service.start_up_done(idp, progress, starts, "Each realm is served once it is done.")
        return image_switch.realm_lines(idp.call("health", {}))[0]
