# SPDX-License-Identifier: Apache-2.0
"""The box-wide `host_patching` setting in boxmunge.yml.

    host_patching:
      docker: window            # window (the default) or manual
      window: "03:00-05:00"     # local time; may cross midnight ("23:30-01:30")
      accept_unpatched_docker: false

`docker: window` patches Docker Engine, containerd/runc and the Docker CLI
plugins inside `window` each night (docker_patch). `docker: manual` leaves
them to the operator and needs `accept_unpatched_docker: true` beside it:
a held container runtime keeps every fixed flaw in the layer between the
containers and the host. The setting is the operator's alone: it lives only
in boxmunge.yml, which is root's and edited by hand; no project manifest,
deploy-shell command, MCP tool or API action reads or writes it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, time
from typing import Any

DOCKER_MODES = ("window", "manual")
DEFAULT_WINDOW = "03:00-05:00"
DEFAULTS: dict[str, Any] = {"docker": "window", "window": DEFAULT_WINDOW,
                            "accept_unpatched_docker": False}
RISK = ("Docker Engine, containerd and runc are not patched automatically on this box "
        "(host_patching.docker: manual). They are the boundary between every container and "
        "the host: until you install their updates, each fixed flaw in them stays open here.")
_WINDOW_RE = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])")


@dataclass(frozen=True)
class Window:
    start: time
    end: time

    def holds(self, now: datetime) -> bool:
        """Whether `now` (local time) is inside the window."""
        t = now.time()
        if self.start <= self.end:
            return self.start <= t < self.end
        return t >= self.start or t < self.end

    def __str__(self) -> str:
        return f"{self.start:%H:%M}-{self.end:%H:%M}"


def parse_window(text: Any) -> Window | None:
    """`HH:MM-HH:MM` as a Window; None for anything else (an empty one too)."""
    match = _WINDOW_RE.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        return None
    h1, m1, h2, m2 = (int(g) for g in match.groups())
    window = Window(time(h1, m1), time(h2, m2))
    return None if window.start == window.end else window


def acknowledgement_problem(block: dict[str, Any]) -> str | None:
    """docker: manual stands only beside accept_unpatched_docker: true."""
    if block.get("docker") == "manual" and block.get("accept_unpatched_docker") is not True:
        return (f"docker: manual needs accept_unpatched_docker: true beside it. {RISK} "
                f"Remove docker: manual to have them patched in the window instead.")
    return None


@dataclass(frozen=True)
class DockerPatching:
    """host_patching for Docker, as validated by load_config."""
    mode: str
    window: Window

    @property
    def manual(self) -> bool:
        return self.mode == "manual"


def docker_patching(config: dict[str, Any]) -> DockerPatching:
    """The setting from a config load_config has checked (reads host_patching)."""
    block = config["host_patching"]
    window = parse_window(block["window"])
    if window is None:
        raise ValueError("host_patching.window was not validated")
    return DockerPatching(block["docker"], window)
