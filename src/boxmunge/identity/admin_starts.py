# SPDX-License-Identifier: Apache-2.0
"""Starting admin again when it ends by itself while it starts (contract v2 §6.23, §9.1).

Admin counts which realm's start-up step it ended in, and sets a realm aside at the second
end, so that the others are served. It can only do that at its next start, so whoever starts
it (the unit, an image switch, a restore, retry-start-up) starts it again, up to LIMIT times
in all: 2 x realms + 1 is what the contract needs when every realm ends it twice. An end
outside any realm's step is counted by nobody else, and stops at the same limit.

The ended container is started again as it is. Admin isn't stopped in between: a finished
stop drops its count. One that refused to start (exit code 1: something on the box, named in
its log) isn't started again, since the next start would end the same way.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from boxmunge.identity import host_paths, realms

ADMIN = host_paths.CONTAINERS[1]
STOPPED, REFUSED, KILLED = 0, 1, 137


def limit(paths) -> int:
    """Every realm in realms.json counts: a retired one's clean-up is start-up work too."""
    return 2 * len((realms.load(paths) or realms.empty())["realms"]) + 1


@dataclass
class AdminStarts:
    """The starts of admin on one image, for one start of the service. `docker` is service.Docker."""
    docker: object
    paths: object
    count: int = 1

    def again(self) -> bool:
        """Start admin again when it ended by itself; False when it didn't. Raises ServiceError
        when it refused to start, or ended as often as it may."""
        if not self._may_start_again():
            return False
        self.docker.start(ADMIN)
        return True

    def _may_start_again(self) -> bool:
        """Whether admin ended by itself and the next start, counted here, is within the limit."""
        code = self.docker.exit_code(ADMIN)
        if code is None or code == STOPPED:
            return False
        if code == REFUSED:
            self._give_up("The identity service refused to start", code)
        if self.count >= limit(self.paths):
            self._give_up(f"The identity service ended by itself at each of {self.count} starts", code)
        self.count += 1
        return True

    def through(self, step: Callable[[], None]) -> None:
        """Run `step`, which starts admin and waits until it is healthy, again after each end of
        admin during it. An end from before the step (the box's last stop, say) isn't why it
        failed, and its own failure is raised."""
        while True:
            before = self.docker.last_end(ADMIN)
            try:
                return step()
            except Exception:  # noqa: BLE001 -- raised again unless admin ended in it and may start again
                end = self.docker.last_end(ADMIN)
                if end is None or before is not None and end[1] == before[1] or not self._may_start_again():
                    raise

    @staticmethod
    def _give_up(what: str, code: int) -> None:
        from boxmunge.identity.service import ServiceError
        memory = " That code usually means the box or the container ran out of memory." if code == KILLED else ""
        raise ServiceError(f"{what} ({ADMIN}, exit code {code}).{memory} Read docker logs {ADMIN}, fix what it names, "
                           f"then run: sudo systemctl restart {host_paths.UNIT}")
