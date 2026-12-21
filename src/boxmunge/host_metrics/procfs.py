# SPDX-License-Identifier: Apache-2.0
"""Box-wide counters from /proc and /sys: pure parsers plus one reader.

Every file here is kernel-owned: deploy cannot write /proc or /sys, so they
are read with a plain bounded open (read_text) rather than fs_nofollow.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from boxmunge.host_metrics import UNREADABLE, Missing

MAX_BYTES = 1 << 20
SECTOR_BYTES = 512
_PER_CPU = re.compile(r"cpu[0-9]+ ")


def read_text(path: Path) -> str:
    """A kernel file's text, refused past MAX_BYTES."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{path} is larger than {MAX_BYTES} bytes")
    return data.decode("utf-8", "replace")


def parse_cpu(text: str) -> tuple[int, int, int]:
    """(busy jiffies, total jiffies, CPU count) from /proc/stat. Guest time
    is already inside user time, so only the first eight counters count."""
    lines = text.splitlines()
    head = lines[0].split() if lines else []
    if len(head) < 9 or head[0] != "cpu":
        raise ValueError("/proc/stat has no aggregate cpu line with eight counters")
    values = [int(value) for value in head[1:9]]
    cpus = sum(1 for line in lines if _PER_CPU.match(line))
    if cpus == 0:
        raise ValueError("/proc/stat lists no cpuN lines")
    total = sum(values)
    return total - values[3] - values[4], total, cpus


def parse_meminfo(text: str) -> tuple[int, int]:
    """(total bytes, available bytes) from /proc/meminfo."""
    fields = {}
    for line in text.splitlines():
        name, _, rest = line.partition(":")
        fields[name] = rest.split()
    try:
        return int(fields["MemTotal"][0]) * 1024, int(fields["MemAvailable"][0]) * 1024
    except (KeyError, IndexError) as e:
        raise ValueError(f"/proc/meminfo has no usable MemTotal and MemAvailable ({e})") from e


def parse_net_dev(text: str, include: Callable[[str], bool]) -> tuple[int, int]:
    """(received bytes, sent bytes) summed over the interfaces *include* accepts."""
    rx = tx = 0
    for line in text.splitlines()[2:]:
        name, colon, rest = line.partition(":")
        fields = rest.split()
        if not colon or len(fields) < 16:
            raise ValueError(f"unreadable net/dev line {line.strip()[:80]!r}")
        if include(name.strip()):
            rx += int(fields[0])
            tx += int(fields[8])
    return rx, tx


def parse_diskstats(text: str, include: Callable[[str], bool]) -> tuple[int, int]:
    """(read bytes, written bytes) summed over the devices *include* accepts."""
    read = written = 0
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 14:
            raise ValueError(f"unreadable /proc/diskstats line {line.strip()[:80]!r}")
        if include(parts[2]):
            read += int(parts[5]) * SECTOR_BYTES
            written += int(parts[9]) * SECTOR_BYTES
    return read, written


def source(label: str, read: Callable[[], Any]) -> Any:
    """read(), or a Missing whose detail names *label* and the error."""
    try:
        return read()
    except (OSError, ValueError) as e:
        return Missing(UNREADABLE, f"Cannot read {label}: {e}")


class BoxSources:
    """The box-wide counters. Network counts physical interfaces only and
    disk I/O whole physical disks only (by where their sysfs entry resolves): veth, bridges, loop, dm and md
    devices carry the same bytes again."""

    def __init__(self, proc: Path = Path("/proc"), sys: Path = Path("/sys"),
                 disk_path: str = "/") -> None:
        self.proc, self.sys, self.disk_path = proc, sys, disk_path

    def _physical_interface(self, name: str) -> bool:
        """Only an interface that still has a sysfs entry outside
        devices/virtual: one that vanished since net/dev was read (a veth
        torn down) is not counted as physical."""
        real = os.path.realpath(self.sys / "class" / "net" / name)
        return name != "lo" and "/devices/virtual/" not in real and os.path.exists(real)

    def _whole_disks(self) -> frozenset[str]:
        with os.scandir(self.sys / "block") as entries:
            return frozenset(entry.name for entry in entries
                             if "/devices/virtual/" not in os.path.realpath(entry.path))

    def _disk_io(self) -> tuple[int, int]:
        disks = self._whole_disks()
        return parse_diskstats(read_text(self.proc / "diskstats"), disks.__contains__)

    def _disk_space(self) -> tuple[int, int]:
        stats = os.statvfs(self.disk_path)
        total = stats.f_blocks * stats.f_frsize
        return total - stats.f_bfree * stats.f_frsize, total

    def read(self) -> dict[str, Any]:
        return {
            "cpu": source(f"{self.proc}/stat", lambda: parse_cpu(read_text(self.proc / "stat"))),
            "memory": source(f"{self.proc}/meminfo",
                             lambda: parse_meminfo(read_text(self.proc / "meminfo"))),
            "network": source(f"{self.proc}/net/dev", lambda: parse_net_dev(
                read_text(self.proc / "net" / "dev"), self._physical_interface)),
            "disk_io": source(f"{self.proc}/diskstats", self._disk_io),
            "disk_space": source(f"the filesystem at {self.disk_path}", self._disk_space),
        }
