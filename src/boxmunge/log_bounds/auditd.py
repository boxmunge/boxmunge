# SPDX-License-Identifier: Apache-2.0
"""auditd: two keys of auditd.conf, a rotation when due, and pruning by age.

auditd has no drop-in directory, so boxmunge manages two keys in
/etc/audit/auditd.conf itself: num_logs (enough files for max_age of daily
rotations, at most 99, which every auditd accepts; a count cap only ever
keeps less) and max_log_file_action = ROTATE. Each managed line is preceded
by a comment holding the line it replaced, which unsetting puts back: the
operator's (or Debian's) own values return, whatever they were.

auditd(8) documents SIGHUP (re-read the configuration), sent when the file
changes, and SIGUSR1 (rotate the logs now), sent when the active log's first
record is over a day old (horizon.rotate_before); both go to auditd's main
process only. After a rotation the run waits for audit.log to be a new file,
then removes each audit.log.N whose first record (msg=audit(<epoch>...)) is
older than the cutoff.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import BoundsError, Layout, Report
from boxmunge.log_bounds.horizon import Horizon

SOURCE = "auditd"
UNIT = "auditd.service"
MAX_NUM_LOGS = 99
WAS = "# boxmunge retention (logging.max_age) replaced: "
ABSENT = "(nothing)"
ROTATE_WAIT_SECONDS = 10.0
_KEY = re.compile(r"\s*([a-z_]+)\s*=\s*(.*?)\s*")
_AUDIT_TIME = re.compile(r".*?msg=audit\((\d+)(?:\.\d+)?:\d+\)")
_ROTATED = re.compile(r"\.(\d+)")


def wanted_keys(horizon: Horizon) -> dict[str, str]:
    return {"num_logs": str(min(MAX_NUM_LOGS, horizon.days + 2)),
            "max_log_file_action": "ROTATE"}


def original(text: str, path: Path) -> str:
    """auditd.conf with boxmunge's lines replaced by what they replaced."""
    out: list[str] = []
    lines = text.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith(WAS):
            nxt = lines[i + 1] if i + 1 < len(lines) else ""
            if _KEY.fullmatch(nxt.rstrip("\n")) is None:
                raise BoundsError(f"{path}: a boxmunge retention comment is not followed by "
                                  f"the setting it manages; restore the file by hand")
            was = line[len(WAS):].rstrip("\n")
            if was != ABSENT:
                out.append(was + "\n")
            i += 2
            continue
        out.append(line)
        i += 1
    return "".join(out)


def _keys(text: str) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for n, line in enumerate(text.splitlines()):
        m = _KEY.fullmatch(line)
        if m and not line.lstrip().startswith("#"):
            found.setdefault(m[1], []).append(n)
    return found


def render(base: str, horizon: Horizon | None, path: Path) -> str:
    if horizon is None:
        return base
    lines = base.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    keys = _keys(base)
    for key, value in wanted_keys(horizon).items():
        at = keys.get(key, [])
        if len(at) > 1:
            raise BoundsError(f"{path} sets {key} more than once; leave one, then run "
                              f"`sudo boxmunge-server _retention-apply`")
        new = f"{key} = {value}\n"
        if at:
            lines[at[0]] = f"{WAS}{lines[at[0]].rstrip(chr(10))}\n{new}"
        else:
            lines.append(f"{WAS}{ABSENT}\n{new}")
    return "".join(lines)


def log_file(text: str) -> str:
    at = _keys(text).get("log_file")
    if not at:
        return "/var/log/audit/audit.log"
    m = _KEY.fullmatch(text.splitlines()[at[-1]])
    return m[2] if m else "/var/log/audit/audit.log"


def apply(layout: Layout, host, horizon: Horizon | None, report: Report) -> None:
    path = layout.auditd_conf
    current = files.read_config(path)
    if current is None:
        if horizon is None:
            return
        raise BoundsError(f"{path} is missing: auditd is not installed as boxmunge expects; "
                          f"its logs are not bounded")
    wanted = render(original(current, path), horizon, path)
    if files.sync_then(path, wanted, layout, lambda: host.signal_main(UNIT, "HUP")):
        report.did(SOURCE, f"{'set' if horizon else 'restored'} num_logs and "
                           f"max_log_file_action in {path}; auditd re-read it")
    if horizon is None:
        return
    _rotate_and_prune(layout.at(log_file(wanted)), host, horizon, report)


def first_record(dir_fd: int, name: str, where: Path) -> tuple[float | None, tuple[int, int]]:
    line, ident = files.first_line(dir_fd, name, where)
    if not line:
        return None, ident
    m = _AUDIT_TIME.match(line)
    if m is None:
        raise BoundsError(f"{where / name}: its first line is not an audit record; left in place")
    return float(m[1]), ident


def _rotate_and_prune(active: Path, host, horizon: Horizon, report: Report) -> None:
    fd = files.open_dir(active.parent)
    if fd is None:
        raise BoundsError(f"{active.parent} does not exist")
    try:
        before = files.identity(fd, active.name)
        if before is not None:
            oldest, _ = first_record(fd, active.name, active.parent)
            if oldest is not None and oldest < horizon.rotate_before:
                host.signal_main(UNIT, "USR1")
                _wait_rotated(fd, active, before)
                report.did(SOURCE, f"rotated {active}")
        removed, problems = 0, []
        for name in files.entries(fd):
            suffix = name[len(active.name):] if name.startswith(active.name) else ""
            if not _ROTATED.fullmatch(suffix):
                continue
            try:
                oldest, ident = first_record(fd, name, active.parent)
                if oldest is not None and oldest < horizon.cutoff:
                    removed += files.remove_same(fd, name, ident, active.parent)
            except BoundsError as e:
                problems.append(str(e))
    finally:
        os.close(fd)
    if removed:
        report.did(SOURCE, f"removed {removed} rotated log(s) holding records older than "
                           f"{horizon.days - 1} day(s)")
    if problems:
        raise BoundsError("; ".join(problems))


def _wait_rotated(fd: int, active: Path, before: tuple[int, int]) -> None:
    deadline = time.monotonic() + ROTATE_WAIT_SECONDS
    while files.identity(fd, active.name) in (before, None):
        if time.monotonic() >= deadline:
            raise BoundsError(f"auditd did not rotate {active} within {ROTATE_WAIT_SECONDS:.0f}s "
                              f"of SIGUSR1; `sudo journalctl -u auditd` may say why")
        time.sleep(0.1)
