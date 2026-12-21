# SPDX-License-Identifier: Apache-2.0
"""auditd: two keys of auditd.conf, a rotation when due, and pruning by age.

auditd has no drop-in directory, so boxmunge manages two keys in
/etc/audit/auditd.conf itself: num_logs (enough files for max_age of daily
rotations, at most 99, which every auditd accepts; a count cap only ever
keeps less) and max_log_file_action = ROTATE. Each managed line is preceded
by a comment holding the line it replaced and the line boxmunge set: unsetting
puts the replaced line back, so the operator's (or Debian's) own values
return, whatever they were. A managed line edited by hand is reported and the
file left alone. Disk use can reach num_logs x max_log_file (32 x 8 MB for
30d on Debian's defaults; up to 99 x 8 MB): the plan says how much.

auditd(8) documents SIGHUP (re-read the configuration), sent when the file
changes, and SIGUSR1 (rotate the logs now), sent when the active log's first
record is over a day old (horizon.rotate_before); both go to auditd's main
process only. After a rotation the run waits for audit.log to be a new file,
then judges each audit.log.N by its first record (msg=audit(<epoch>...)) and
its last write, its newest record (horizon.goes).
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import BoundsError, Layout
from boxmunge.log_bounds.plan import Config, Rotate, SourcePlan
from boxmunge.log_bounds.horizon import Horizon

SOURCE = "auditd"
UNIT = "auditd.service"
MAX_NUM_LOGS = 99
MARK = "# boxmunge retention (logging.max_age) set "
ABSENT = "(nothing)"
_MARKED = re.compile(re.escape(MARK) + r"(?P<set>.+?), replacing: (?P<was>.*)")
ROTATE_WAIT_SECONDS = 10.0
_KEY = re.compile(r"\s*([a-z_]+)\s*=\s*(.*?)\s*")
_AUDIT_TIME = re.compile(r".*?msg=audit\((\d+)(?:\.\d+)?:\d+\)")
_ROTATED = re.compile(r"\.(\d+)")


def wanted_keys(horizon: Horizon) -> dict[str, str]:
    return {"num_logs": str(min(MAX_NUM_LOGS, horizon.days + 2)),
            "max_log_file_action": "ROTATE"}


def original(text: str, path: Path) -> str:
    """auditd.conf with boxmunge's lines replaced by what they replaced.
    Raises BoundsError for a managed line not as boxmunge set it."""
    out: list[str] = []
    lines = text.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        marked = _MARKED.fullmatch(lines[i].rstrip("\n"))
        if marked is None:
            out.append(lines[i])
            i += 1
            continue
        nxt = lines[i + 1].rstrip("\n") if i + 1 < len(lines) else ""
        if nxt != marked["set"]:
            raise BoundsError(f"{path}: the line after boxmunge's comment reads {nxt!r}, not "
                              f"{marked['set']!r} as boxmunge set it (edited by hand?); the "
                              f"file is left alone. Put it back, or remove both lines and "
                              f"restore {marked['was']!r}; "
                              f"the daily log-retention run (04:30) then applies it")
        if marked["was"] != ABSENT:
            out.append(marked["was"] + "\n")
        i += 2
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
            raise BoundsError(f"{path} sets {key} more than once; leave one; "
                              f"the daily log-retention run (04:30) then applies it")
        new = f"{key} = {value}"
        if at:
            lines[at[0]] = f"{MARK}{new}, replacing: {lines[at[0]].rstrip(chr(10))}\n{new}\n"
        else:
            lines.append(f"{MARK}{new}, replacing: {ABSENT}\n{new}\n")
    return "".join(lines)


def _value(text: str, key: str, default: str) -> str:
    at = _keys(text).get(key)
    m = _KEY.fullmatch(text.splitlines()[at[-1]]) if at else None
    return m[2] if m else default


def disk_use(text: str) -> str:
    """num_logs x max_log_file, as the operator should expect it."""
    num, size = _value(text, "num_logs", "5"), _value(text, "max_log_file", "8")
    try:
        total = f"up to {int(num) * int(size)} MB of audit logs"
    except ValueError:
        total = "disk use unknown"
    return f"num_logs {num} x max_log_file {size} MB: {total}"


def num_logs(text: str) -> str:
    return _value(text, "num_logs", "5")


def log_file(text: str) -> str:
    return _value(text, "log_file", "/var/log/audit/audit.log")


def keeps_fewer(current: str, wanted: str) -> bool:
    """Whether auditd would delete logs sooner with `wanted` than `current`:
    ROTATE (the only action that deletes) where it was another, or fewer
    num_logs. An unreadable num_logs counts as fewer."""
    action = _value(wanted, "max_log_file_action", "ROTATE").upper()
    if action != "ROTATE":
        return False
    if _value(current, "max_log_file_action", "ROTATE").upper() != "ROTATE":
        return True
    try:
        return int(_value(wanted, "num_logs", "5")) < int(_value(current, "num_logs", "5"))
    except ValueError:
        return True


def plan(layout: Layout, host, horizon: Horizon | None, held: bool = False) -> SourcePlan:
    """While a preservation hold keeps auditd, a change to auditd.conf that
    would keep fewer logs is not made (keeps_fewer); one keeping more is."""
    out = SourcePlan(SOURCE)
    path = layout.auditd_conf
    current = files.read_config(path)
    if current is None:
        if horizon is not None or held:
            out.notes.append(f"auditd is not installed ({path} is missing): nothing to bound")
        return out
    wanted = render(original(current, path), horizon, path)
    if held and wanted != current and keeps_fewer(current, wanted):
        out.notes.append(f"held: {path} left as it is ({disk_use(current)}); the change "
                         f"would keep fewer audit logs")
        wanted = current
    if wanted != current or str(path) in layout.unconfirmed:
        out.actions.append(Config(path, wanted, "auditd re-reads it (SIGHUP)",
                                  lambda: _signal(host, "HUP"),
                                  detail=disk_use(wanted) if horizon else "",
                                  restart_only=wanted == current))
    if horizon is not None:
        _plan_logs(layout.at(log_file(wanted)), host, horizon, out)
    return out


def first_record(dir_fd: int, name: str, where: Path) -> tuple[float | None, os.stat_result]:
    line, st = files.first_line(dir_fd, name, where)
    if not line:
        return None, st
    m = _AUDIT_TIME.match(line)
    if m is None:
        raise BoundsError(f"{where / name}: its first line is not an audit record; left in place")
    return float(m[1]), st


def _plan_logs(active: Path, host, horizon: Horizon, out: SourcePlan) -> None:
    fd = files.open_dir(active.parent)
    if fd is None:
        raise BoundsError(f"{active.parent} does not exist")
    try:
        try:
            oldest, st = (first_record(fd, active.name, active.parent)
                          if files.identity(fd, active.name) is not None else (None, None))
        except BoundsError as e:
            out.problems.append(str(e))
            oldest = None
        if oldest is not None and oldest < horizon.rotate_before:
            ident = files.ident_of(st)

            def rotate() -> None:
                _signal(host, "USR1")
                _wait_rotated(active, ident)
            out.actions.append(Rotate(f"{active} (auditd SIGUSR1)", rotate))
            out.judge(horizon, active.parent, active.name, st, oldest, st.st_mtime,
                      rotated_from=active.name, rotated_to=f"{active.name}.1")
        for name in files.entries(fd):
            suffix = name[len(active.name):] if name.startswith(active.name) else ""
            if not _ROTATED.fullmatch(suffix):
                continue
            try:
                oldest, st = first_record(fd, name, active.parent)
            except BoundsError as e:
                out.problems.append(str(e))
                continue
            if oldest is not None:      # its newest record: when it was last written
                out.judge(horizon, active.parent, name, st, oldest, st.st_mtime)
    finally:
        os.close(fd)


def _wait_rotated(active: Path, before: tuple[int, int]) -> None:
    deadline = time.monotonic() + ROTATE_WAIT_SECONDS
    while _identity(active) in (before, None):
        if time.monotonic() >= deadline:
            raise BoundsError(f"auditd did not rotate {active} within {ROTATE_WAIT_SECONDS:.0f}s "
                              f"of SIGUSR1; `sudo journalctl -u auditd` may say why")
        time.sleep(0.1)


def _identity(path: Path) -> tuple[int, int] | None:
    fd = files.open_dir(path.parent)
    if fd is None:
        return None
    try:
        return files.identity(fd, path.name)
    finally:
        os.close(fd)


def _signal(host, signal: str) -> None:
    host.signal_main(UNIT, signal)
    host.ensure_active(UNIT)
