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
logrotate's `<name>.N`, gzipped or not) is judged by its first line and its
last write, its newest line (horizon.goes). A first line without the log's timestamp is reported and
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
from boxmunge.log_bounds.base import InvalidConfig, BoundsError, Layout
from boxmunge.log_bounds.plan import Remove, Rotate, SourcePlan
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
    try:
        return datetime(year, month, day, hh, mm, ss).timestamp()
    except ValueError:
        return None


def fail2ban_time(line: str) -> float | None:
    m = _FAIL2BAN.match(line)
    try:
        return None if m is None else datetime(*map(int, m.groups())).timestamp()
    except ValueError:
        return None


@dataclass(frozen=True)
class TextLog:
    path: Path               # the active file
    stamp: Any               # first line -> epoch seconds, or None

    @property
    def closed(self) -> re.Pattern[str]:
        name = re.escape(self.path.name)
        stem, ext = os.path.splitext(self.path.name)
        return re.compile(rf"{name}\.\d{{8}}T\d{{6}}Z(\.gz)?|{name}\.\d+(\.gz)?|"
                          rf"{re.escape(stem)}-\d{{4}}-\d{{2}}-\d{{2}}T\d{{2}}-\d{{2}}-\d{{2}}"
                          rf"\.\d{{3}}{re.escape(ext)}(\.gz)?")


def _oldest(dir_fd: int, name: str, log: TextLog) -> tuple[float | None, os.stat_result]:
    """The first record's time (None for an empty file) and the file's stat."""
    line, st = files.first_line(dir_fd, name, log.path.parent)
    if not line:
        return None, st
    when = log.stamp(line)
    if when is None:
        raise BoundsError(f"{log.path.parent / name}: its first line has no timestamp this "
                          f"log's format carries; left in place")
    return when, st


def _plan_log(log: TextLog, horizon: Horizon, out: SourcePlan) -> bool:
    """Adds the log's removals to `out`. True when the active file is due a rotation."""
    fd = files.open_dir(log.path.parent)
    if fd is None:
        raise BoundsError(f"{log.path.parent} does not exist")
    rename = False
    try:
        names = files.entries(fd)
        for name in names:
            if name != log.path.name and not log.closed.fullmatch(name):
                continue
            try:
                oldest, st = _oldest(fd, name, log)
            except BoundsError as e:
                out.problems.append(str(e))
                continue
            if oldest is None:
                continue
            active = name == log.path.name
            if active:
                if oldest >= horizon.rotate_before:
                    continue          # the active file stays open, unjudged
                rename = True
            # Its newest line: when it was last written.
            out.judge(horizon, log.path.parent, name, st, oldest, st.st_mtime,
                      rotated_from=name if active else None,
                      rotated_to=_target(log, horizon) if active else None)
    finally:
        os.close(fd)
    return rename


def _target(log: TextLog, horizon: Horizon) -> str:
    return f"{log.path.name}.{horizon.now.strftime('%Y%m%dT%H%M%SZ')}"


def _rename(log: TextLog, horizon: Horizon) -> str:
    target = _target(log, horizon)
    _in_dir(log, lambda fd: files.rename_away(fd, log.path.name, target, log.path.parent))
    return target


def _rename_back(log: TextLog, target: str) -> None:
    """Undo a rename whose reopen failed, unless the service has opened a new file."""
    def back(fd: int) -> None:
        if files.identity(fd, log.path.name) is None:
            files.rename_away(fd, target, log.path.name, log.path.parent)
    _in_dir(log, back)


def _in_dir(log: TextLog, act) -> None:
    fd = files.open_dir(log.path.parent)
    if fd is None:
        raise BoundsError(f"{log.path.parent} does not exist")
    try:
        act(fd)
    finally:
        os.close(fd)


def _plan(source: str, logs: list[TextLog], horizon: Horizon, *, how: str, reopen,
          check, precheck=lambda: None) -> SourcePlan:
    """The rotation first runs `precheck` (CrowdSec's own config test, before
    anything is renamed), renames each due file aside and has the service
    reopen them (`reopen`); should that fail, each is renamed back (the
    service still writes to it). The new files then get the owner and mode
    the old ones had (fail2ban recreates its log 0600 root:root), and only
    then is the service checked to be running (`check`)."""
    out = SourcePlan(source)
    due = [log for log in logs if _plan_log(log, horizon, out)]
    removals, out.actions = out.actions, []
    if due:
        def run() -> None:
            precheck()
            modes = {log.path: os.stat(log.path, follow_symlinks=False) for log in due}
            renamed = [(log, _rename(log, horizon)) for log in due]
            try:
                reopen()
            except BoundsError:
                for log, target in renamed:
                    _rename_back(log, target)
                raise
            for log in due:
                files.match_owner_mode(log.path, modes[log.path])
            check()
        out.actions.append(Rotate(f"rename {', '.join(str(log.path) for log in due)} "
                                  f"aside; {how}", run))
    out.actions.extend(removals)
    return out


def _merged(base: dict, over: dict) -> dict:
    out = dict(base)
    for key, value in over.items():
        out[key] = (_merged(out[key], value) if isinstance(out.get(key), dict)
                    and isinstance(value, dict) else value)
    return out


def _yaml_mapping(text: str | None, path: Path) -> dict:
    try:
        doc = (yaml.safe_load(text) if text else None) or {}   # empty or comments only
    except yaml.YAMLError as e:
        raise BoundsError(f"{path} is not valid YAML: {e}") from e
    if not isinstance(doc, dict):
        raise BoundsError(f"{path} is not a YAML mapping")
    return doc


def crowdsec(layout: Layout, host, horizon: Horizon | None) -> SourcePlan:
    source = "crowdsec logs"
    if horizon is None:
        return SourcePlan(source)
    text = files.read_config(layout.crowdsec_config)
    if text is None:
        return SourcePlan(source, notes=[f"CrowdSec is not installed "
                                         f"({layout.crowdsec_config} is missing): nothing to bound"])
    config = _merged(_yaml_mapping(text, layout.crowdsec_config),
                     _yaml_mapping(files.read_config(layout.crowdsec_local), layout.crowdsec_local))
    common = config.get("common") or {}
    if not isinstance(common, dict):
        raise BoundsError(f"CrowdSec's common block is not a mapping; its logs are not bounded")
    media = common.get("log_media")
    if media == "stdout":
        return SourcePlan(source, notes=["CrowdSec logs to the journal, which is bounded above"])
    if media != "file":
        raise BoundsError(f"CrowdSec's common.log_media is {media!r}, neither 'file' nor "
                          f"'stdout'; its logs are not bounded")
    log_dir = layout.at(str(common.get("log_dir") or "/var/log/"))
    logs = [TextLog(log_dir / name, logrus_time) for name in ("crowdsec.log", "crowdsec_api.log")]
    out = _plan(source, logs, horizon, how="reload crowdsec",
                precheck=lambda: host.crowdsec_check(layout.crowdsec_config),
                reopen=lambda: host.reload("crowdsec"),
                check=lambda: host.ensure_active("crowdsec"))
    if any(isinstance(a, Rotate) for a in out.actions):   # removals alone need no reload
        try:
            host.crowdsec_check(layout.crowdsec_config)
        except InvalidConfig as e:
            # No rotation (it needs a reload); old closed logs still go.
            out.problems.append(f"{e}; its logs are not rotated (that needs a reload)")
            out.actions = [a for a in out.actions if not isinstance(a, Rotate)
                           and not (isinstance(a, Remove) and a.rotated_from)]
            out.kept = [k for k in out.kept if k.name not in {_target(log, horizon)
                                                              for log in logs}]
    return out


def fail2ban_target(answer: str) -> str:
    """The target in `fail2ban-client get logtarget`'s answer
    ("Current logging target is:\\n`- /var/log/fail2ban.log")."""
    last = answer.strip().splitlines()[-1] if answer.strip() else ""
    if not last.startswith("`- "):
        raise BoundsError(f"cannot read fail2ban's log target from {answer.strip()!r}")
    return last[3:].strip()


def fail2ban(layout: Layout, host, horizon: Horizon | None) -> SourcePlan:
    source = "fail2ban log"
    if horizon is None:
        return SourcePlan(source)
    if not host.installed("fail2ban-client"):
        return SourcePlan(source, notes=["fail2ban is not installed: nothing to bound"])
    target = fail2ban_target(host.fail2ban("get", "logtarget"))
    if target.upper() in _JOURNAL_TARGETS:
        return SourcePlan(source, notes=[f"fail2ban logs to {target}, which the journal holds; "
                                         f"bounded above"])
    if not target.startswith("/"):
        raise BoundsError(f"fail2ban's log target {target!r} is not a file boxmunge can bound")
    log = TextLog(layout.at(target), fail2ban_time)
    return _plan(source, [log], horizon, how="fail2ban-client flushlogs",
                 reopen=lambda: host.fail2ban("flushlogs"),
                 check=lambda: host.ensure_active("fail2ban"))
