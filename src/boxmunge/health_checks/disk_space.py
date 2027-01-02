# SPDX-License-Identifier: Apache-2.0
"""Health check: is there room left on the disks boxmunge and Docker write to?

One measurement and one set of thresholds, for `health`, `doctor` and the
alert root's five-minute tick sends: the filesystem holding boxmunge's root
and the one holding Docker's data root, named once when they are the same.
Under WARN_BELOW warns; under ERROR_BELOW is an error, except while an
upgrade is on probation or in progress. A full disk is the box's, and going
back to the previous release frees nothing, so it must not trigger that:
the shim rolls back on a health *error* it had not seen before (health.sh),
and the row then warns, saying why. The alert does not depend on the row,
so it goes out either way.

Docker's data root is closed to deploy on a remapped box. Root's record
(root_health) then gives deploy the whole row.
"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Literal

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.docker_run import DockerError, run
from boxmunge.log import log_error
from boxmunge.notify import notify
from boxmunge.state import StateError, read_state, write_state
from boxmunge.upgrade_state import UpgradeStateError, read_probation
from boxmunge.userns.autocommit import HEALTH_CONTEXT

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "disk-space"
GB = 1024**3
WARN_BELOW = 5 * GB
ERROR_BELOW = 1 * GB
NEXT_STEP = ("Make room: `unstage <project>` for staging copies you have finished with, or "
             "`project-delete <project>` for projects you no longer need; see OPERATIONS.md, "
             "'Disk space'")
REPEAT_AFTER = timedelta(days=1)
_MARKERS = ("upgrade-inflight", "rollback-inflight")

Level = Literal["ok", "low", "critical"]


@dataclass(frozen=True)
class Filesystem:
    path: str
    holds: str
    free: int

    @property
    def level(self) -> Level:
        if self.free < ERROR_BELOW:
            return "critical"
        return "low" if self.free < WARN_BELOW else "ok"

    def __str__(self) -> str:
        return f"{self.free / GB:.1f} GB free on {self.path} ({self.holds})"


@dataclass
class Reading:
    filesystems: list[Filesystem] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)      # why a disk could not be read
    needs_root: list[str] = field(default_factory=list)  # the same, for want of root


CONTAINERD_ROOT = "/var/lib/containerd"


def docker_root() -> str:
    """dockerd's data root (with userns-remap, its remapped one)."""
    try:
        root = run(["docker", "info", "--format", "{{.DockerRootDir}}"],
                   capture=True, timeout=10).stdout.strip()
    except OSError as e:
        raise DockerError(f"cannot run docker: {e}") from e
    if not root.startswith("/"):
        raise DockerError(f"docker info gave no data directory ({root!r})")
    return root


def _usage(path: str) -> tuple[int, int]:
    """(the filesystem's device, bytes free to an ordinary user)."""
    return os.stat(path).st_dev, shutil.disk_usage(path).free


def read_disks(paths: BoxPaths) -> Reading:
    reading = Reading()
    wanted = [(str(paths.root), "boxmunge")]
    try:
        wanted.append((docker_root(), "Docker's data"))
    except DockerError as e:
        reading.unread.append(f"cannot tell where Docker keeps its data, so that disk was "
                              f"not checked: {e}")
    found: dict[int, Filesystem] = {}
    for path, holds in wanted:
        try:
            device, free = _usage(path)
        except PermissionError as e:
            reading.needs_root.append(f"the free space for {holds} needs root ({e})")
        except OSError as e:
            reading.unread.append(f"cannot read the free space for {holds}: {e}")
        else:
            first = found.get(device)
            found[device] = (Filesystem(first.path, f"{first.holds} and {holds}", first.free)
                             if first else Filesystem(path, holds, free))
    # Docker 29's containerd image store keeps images here: checked only when
    # it is a filesystem of its own, not already named above.
    if os.path.exists(CONTAINERD_ROOT):
        try:
            device, free = _usage(CONTAINERD_ROOT)
        except PermissionError as e:
            reading.needs_root.append(f"the free space for containerd's data needs root ({e})")
        except OSError as e:
            reading.unread.append(f"cannot read the free space for containerd's data: {e}")
        else:
            if device not in found:
                found[device] = Filesystem(CONTAINERD_ROOT, "containerd's data", free)
    reading.filesystems = list(found.values())
    return reading


def _judging_an_upgrade(paths: BoxPaths) -> bool:
    """Whether an error now could roll an upgrade back, or hold up the userns
    commit (which itself frees the old Docker store). A probation record that
    cannot be read counts: it may be one."""
    if os.environ.get(HEALTH_CONTEXT) == "1":
        return True
    if any((paths.root / f"env-{slot}" / marker).exists()
           for slot in "ab" for marker in _MARKERS):
        return True
    try:
        return read_probation(paths) is not None
    except UpgradeStateError:
        return True


def check_disk_space(paths: BoxPaths) -> HealthCheck:
    reading = read_disks(paths)
    levels = {fs.level for fs in reading.filesystems}
    problems = reading.unread + reading.needs_root
    if levels <= {"ok"}:
        status = "warn" if reading.unread else "skip" if reading.needs_root else "ok"
        return HealthCheck(NAME, status, "; ".join([str(fs) for fs in reading.filesystems] + problems))
    low = "; ".join(str(fs) for fs in reading.filesystems if fs.level != "ok")
    detail = f"{low}. {NEXT_STEP}"
    if problems:
        detail += f". Also: {'; '.join(problems)}"
    if "critical" not in levels:
        return HealthCheck(NAME, "warn", detail)
    if _judging_an_upgrade(paths):
        return HealthCheck(NAME, "warn", f"critically low: {detail}. (A warning while an upgrade "
                           "is being checked: rolling it back would free nothing)")
    return HealthCheck(NAME, "error", f"critically low: {detail}")


# --- the alert (check-all) ---------------------------------------------------

def _records(paths: BoxPaths, now: datetime) -> dict[str, Any]:
    """{path: {level, at}}: what was last alerted. deploy can write state/, so
    an unusable file is reported and replaced; it costs one repeated alert."""
    path = paths.state / "disk-space-alert.json"
    try:
        records = read_state(path)
        for entry in records.values():
            if entry["level"] not in ("low", "critical") or datetime.fromisoformat(entry["at"]) > now:
                raise ValueError("not a level and a past time")
        return records
    except (StateError, KeyError, TypeError, ValueError) as e:
        log_error("health", f"{path} is unusable ({e}); replacing it", paths)
        return {}


def alert_disk_space(paths: BoxPaths, *, now: datetime | None = None) -> None:
    """Alert when a disk gets low, once until it recovers; when it gets
    critically low, at once and then daily. A disk that recovers is forgotten
    a day after its last alert, so one hovering at a threshold does not alert
    on every crossing. The record is written before the alert is sent: one
    that cannot be written raises (check-all logs it daily) and sends nothing,
    since the same alert would otherwise go out every five minutes. An alert
    no channel took is tried again on the next run."""
    now = now or datetime.now(timezone.utc)
    path = paths.state / "disk-space-alert.json"
    records = _records(paths, now)
    for fs in read_disks(paths).filesystems:
        last = records.get(fs.path)
        aged = last is not None and now - datetime.fromisoformat(last["at"]) >= REPEAT_AFTER
        if fs.level == "ok":
            if aged:
                del records[fs.path]
                write_state(path, records)
            continue
        if last is not None and (fs.level == "low" or (last["level"] == "critical" and not aged)):
            continue
        write_state(path, {**records, fs.path: {"level": fs.level, "at": now.isoformat()}})
        critical = fs.level == "critical"
        if notify(paths, "Disk almost full" if critical else "Disk space is getting low",
                  f"{fs}. {NEXT_STEP}", component="health", priority=1 if critical else 0):
            records[fs.path] = {"level": fs.level, "at": now.isoformat()}
        else:
            write_state(path, records)
