# SPDX-License-Identifier: Apache-2.0
"""CrowdSec's own logs and fail2ban's log: rotated by the run, pruned by age.

Neither rotates by time itself. CrowdSec 1.4.6 writes crowdsec.log and
crowdsec_api.log through lumberjack, which rotates only by size (500 MB) and
prunes only when it rotates or starts; fail2ban's file is rotated weekly by
Debian's logrotate. So a run renames an active file aside once its first
line is over a day old (horizon.rotate_before), to `<name>.<UTC time>`, and
asks the service to open a new one:
- CrowdSec: `systemctl reload crowdsec`. Its SIGHUP handler builds new
  lumberjack loggers for both files (cmd/crowdsec/serve.go reloadHandler,
  types.SetDefaultLoggerConfig, apiserver.NewServer), which create the
  missing file. The names it prunes are `crowdsec-<time>.log`, never ours.
- fail2ban: `fail2ban-client flushlogs`, the command Debian's logrotate
  stanza runs; fail2ban 1.1's file handler is a RotatingFileHandler whose
  doRollover reopens the name.
Then every closed file of the log (ours, lumberjack's `<stem>-<time><ext>`,
logrotate's `<name>.N`, gzipped or not) whose first line is older than the
cutoff is removed. A first line without the log's timestamp is reported and
the file kept. Both stamp local time, as the box's clock reads it.

Unset, nothing here is touched: the archives already made stay, for the
operator to remove or keep.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import BoundsError, Layout, Report
from boxmunge.log_bounds.horizon import Horizon

# logrus TextFormatter with CrowdSec's TimestampFormat "02-01-2006 15:04:05".
_LOGRUS = re.compile(r'time="(\d{2})-(\d{2})-(\d{4}) (\d{2}):(\d{2}):(\d{2})"')
# fail2ban: "2026-12-07 04:12:00,123 fail2ban.server ..."
_FAIL2BAN = re.compile(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})")
_JOURNAL_TARGETS = {"SYSTEMD-JOURNAL", "SYSLOG", "STDOUT", "STDERR"}


def logrus_time(line: str) -> float | None:
    m = _LOGRUS.match(line)
    if m is None:
        return None
    day, month, year, hh, mm, ss = map(int, m.groups())
    return datetime(year, month, day, hh, mm, ss).timestamp()


def fail2ban_time(line: str) -> float | None:
    m = _FAIL2BAN.match(line)
    return None if m is None else datetime(*map(int, m.groups())).timestamp()


@dataclass(frozen=True)
class TextLog:
    path: Path               # the active file
    stamp: Any               # first line -> epoch seconds, or None

    @property
    def ours(self) -> re.Pattern[str]:
        return re.compile(rf"{re.escape(self.path.name)}\.\d{{8}}T\d{{6}}Z")

    @property
    def closed(self) -> re.Pattern[str]:
        name = re.escape(self.path.name)
        stem, ext = os.path.splitext(self.path.name)
        return re.compile(rf"{name}\.\d{{8}}T\d{{6}}Z(\.gz)?|{name}\.\d+(\.gz)?|"
                          rf"{re.escape(stem)}-\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}-\d{{2}}-\d{{2}}"
                          rf"\.\d{{3}}{re.escape(ext)}(\.gz)?")


def _oldest(dir_fd: int, name: str, log: TextLog) -> tuple[float | None, tuple[int, int]]:
    """The first record's time (None for an empty file) and the file's identity."""
    line, ident = files.first_line(dir_fd, name, log.path.parent)
    if not line:
        return None, ident
    when = log.stamp(line)
    if when is None:
        raise BoundsError(f"{log.path.parent / name}: its first line has no timestamp this "
                          f"log's format carries; left in place")
    return when, ident


def rotate_if_due(log: TextLog, horizon: Horizon) -> bool:
    """Rename the active file aside if its first record is over the rotation
    age. True when the service must reopen it: renamed now, or renamed by an
    earlier run whose reopen failed (no active file, one of ours beside it)."""
    fd = files.open_dir(log.path.parent)
    if fd is None:
        raise BoundsError(f"{log.path.parent} does not exist")
    try:
        if files.identity(fd, log.path.name) is None:
            return any(log.ours.fullmatch(name) for name in files.entries(fd))
        oldest, _ = _oldest(fd, log.path.name, log)
        if oldest is None or oldest >= horizon.rotate_before:
            return False
        stamp = horizon.now.strftime("%Y%m%dT%H%M%SZ")
        files.rename_away(fd, log.path.name, f"{log.path.name}.{stamp}", log.path.parent)
        return True
    finally:
        os.close(fd)


def prune(log: TextLog, horizon: Horizon) -> int:
    fd = files.open_dir(log.path.parent)
    if fd is None:
        return 0
    removed, problems = 0, []
    try:
        for name in files.entries(fd):
            if not log.closed.fullmatch(name):
                continue
            try:
                oldest, ident = _oldest(fd, name, log)
                if oldest is not None and oldest < horizon.cutoff:
                    removed += files.remove_same(fd, name, ident, log.path.parent)
            except BoundsError as e:
                problems.append(str(e))
    finally:
        os.close(fd)
    if problems:
        raise BoundsError("; ".join(problems))
    return removed


def _bound(source: str, logs: list[TextLog], horizon: Horizon, report: Report, reopen) -> None:
    rotated = [log for log in logs if rotate_if_due(log, horizon)]
    if rotated:
        reopen()
        report.did(source, f"rotated {', '.join(str(log.path) for log in rotated)}")
    removed = sum(prune(log, horizon) for log in logs)
    if removed:
        report.did(source, f"removed {removed} rotated file(s) holding lines older than "
                           f"{horizon.days - 1} day(s)")


def _merged(base: dict, over: dict) -> dict:
    out = dict(base)
    for key, value in over.items():
        out[key] = (_merged(out[key], value) if isinstance(out.get(key), dict)
                    and isinstance(value, dict) else value)
    return out


def _yaml_mapping(text: str | None, path: Path) -> dict:
    try:
        doc = yaml.safe_load(text) if text else {}
    except yaml.YAMLError as e:
        raise BoundsError(f"{path} is not valid YAML: {e}") from e
    if not isinstance(doc, dict):
        raise BoundsError(f"{path} is not a YAML mapping")
    return doc


def crowdsec(layout: Layout, host, horizon: Horizon | None, report: Report) -> None:
    source = "crowdsec logs"
    if horizon is None:
        return
    text = files.read_config(layout.crowdsec_config)
    if text is None:
        raise BoundsError(f"{layout.crowdsec_config} is missing: CrowdSec is not installed "
                          f"as boxmunge expects; its logs are not bounded")
    config = _merged(_yaml_mapping(text, layout.crowdsec_config),
                     _yaml_mapping(files.read_config(layout.crowdsec_local), layout.crowdsec_local))
    common = config.get("common") or {}
    media = common.get("log_media")
    if media == "stdout":
        report.note(source, "CrowdSec logs to the journal, which is bounded above")
        return
    if media != "file":
        raise BoundsError(f"CrowdSec's common.log_media is {media!r}, neither 'file' nor "
                          f"'stdout'; its logs are not bounded")
    log_dir = layout.at(str(common.get("log_dir") or "/var/log/"))
    logs = [TextLog(log_dir / name, logrus_time) for name in ("crowdsec.log", "crowdsec_api.log")]
    _bound(source, logs, horizon, report, lambda: host.reload("crowdsec"))


def fail2ban_target(answer: str) -> str:
    """The target in `fail2ban-client get logtarget`'s answer
    ("Current logging target is:\\n`- /var/log/fail2ban.log")."""
    last = answer.strip().splitlines()[-1] if answer.strip() else ""
    if not last.startswith("`- "):
        raise BoundsError(f"cannot read fail2ban's log target from {answer.strip()!r}")
    return last[3:].strip()


def fail2ban(layout: Layout, host, horizon: Horizon | None, report: Report) -> None:
    source = "fail2ban log"
    if horizon is None:
        return
    target = fail2ban_target(host.fail2ban("get", "logtarget"))
    if target.upper() in _JOURNAL_TARGETS:
        report.note(source, f"fail2ban logs to {target}, which the journal holds; bounded above")
        return
    if not target.startswith("/"):
        raise BoundsError(f"fail2ban's log target {target!r} is not a file boxmunge can bound")
    log = TextLog(layout.at(target), fail2ban_time)
    _bound(source, [log], horizon, report, lambda: host.fail2ban("flushlogs"))
