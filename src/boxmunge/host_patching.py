# SPDX-License-Identifier: Apache-2.0
"""The box-wide `host_patching` setting in boxmunge.yml.

    host_patching:
      docker: window            # window (the default) or manual
      window: "05:00-06:00"     # local time; may cross midnight ("23:30-01:30")
      accept_unpatched_docker: false

`docker: window` patches Docker Engine, containerd/runc and the Docker CLI
plugins inside `window` each night (docker_patch). `docker: manual` leaves
them to the operator and needs `accept_unpatched_docker: true` beside it:
a held container runtime keeps every fixed flaw in the layer between the
containers and the host. The setting is the operator's alone: it lives only
in boxmunge.yml, which is root's and edited by hand; no project manifest,
deploy-shell command, MCP tool or API action reads or writes it.

The default window opens after the night's jobs (backup 02:00, maintenance
02:30, backup-sync, the OS reboot at 04:00 and the auto-update after it) and
closes before Debian's own apt-daily-upgrade (06:00 on), clear of the hours
a daylight-saving change skips or repeats. A window holding the OS reboot
time (Automatic-Reboot-Time in 20auto-upgrades) is refused by the run and
warned of by `health` (reboot_problem).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, time
from pathlib import Path
from typing import Any

from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.os_updates import AUTO_UPGRADES_CONF

DOCKER_MODES = ("window", "manual")
DEFAULT_WINDOW = "05:00-06:00"
DEFAULTS: dict[str, Any] = {"docker": "window", "window": DEFAULT_WINDOW,
                            "accept_unpatched_docker": False}
RISK = ("Docker Engine, containerd and runc are not patched automatically on this box "
        "(host_patching.docker: manual). They are the boundary between every container and "
        "the host: until you install their updates, each fixed flaw in them stays open here.")
_WINDOW_RE = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])")
_REBOOT_RE = re.compile(r'Unattended-Upgrade::Automatic-Reboot\s+"(\w+)"\s*;')
_REBOOT_TIME_RE = re.compile(
    r'Unattended-Upgrade::Automatic-Reboot-Time\s+"([01]?[0-9]|2[0-3]):([0-5][0-9])"\s*;')


@dataclass(frozen=True)
class Window:
    start: time
    end: time

    def holds_time(self, t: time) -> bool:
        if self.start <= self.end:
            return self.start <= t < self.end
        return t >= self.start or t < self.end

    def holds(self, now: datetime) -> bool:
        """Whether `now` (local time) is inside the window."""
        return self.holds_time(now.time())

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


def reboot_time(conf: Path | None = None) -> time | None:
    """The time unattended-upgrades reboots the box, from 20auto-upgrades;
    None when it does not reboot on a schedule (no file, reboots off, or a
    time that is not HH:MM, such as `now`)."""
    text = read_text_nofollow_or_none(conf or AUTO_UPGRADES_CONF)
    if text is None:
        return None
    enabled = _REBOOT_RE.search(text)
    at = _REBOOT_TIME_RE.search(text)
    if enabled is None or enabled.group(1).lower() != "true" or at is None:
        return None
    return time(int(at.group(1)), int(at.group(2)))


def reboot_problem(window: Window, conf: Path | None = None) -> str | None:
    """Why `window` must move: the OS reboot falls inside it."""
    at = reboot_time(conf)
    if at is None or not window.holds_time(at):
        return None
    return (f"host_patching.window {window} holds the OS reboot at {at:%H:%M} "
            f"(Unattended-Upgrade::Automatic-Reboot-Time in {conf or AUTO_UPGRADES_CONF}), "
            f"which would cut a "
            f"Docker patch short. Move the window (the default is {DEFAULT_WINDOW}) in "
            f"boxmunge.yml.")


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
