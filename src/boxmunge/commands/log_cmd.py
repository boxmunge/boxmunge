# SPDX-License-Identifier: Apache-2.0
"""boxmunge log — query structured operational logs with filtering."""

import json
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.log import MESSAGE_LIMIT
from boxmunge.log_rotation import log_files
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import clean, line


@dataclass
class LogRead:
    """Entries read from the operational log, and one `<file>:<line>: ...`
    for each line that is not an entry (torn by a crash, or hand-edited).
    Torn lines are reported, never dropped: the log must not hide corruption."""

    entries: list[dict[str, Any]] = field(default_factory=list)
    torn: list[str] = field(default_factory=list)


def parse_log_file(path: Path, required_keys: frozenset[str] = frozenset()) -> LogRead:
    """Parse a JSON-lines log file. A missing file has no entries: an
    archive pruned since it was listed, or no log yet.

    logs/ is deploy-writable and root reads here too, so the file is opened
    as its writer opens it: a symlink (dangling or not), a FIFO or a file
    with a second hard link is refused with an OSError naming it. A line is
    torn unless it is a JSON object holding ``required_keys``; bytes that
    are not UTF-8 make their line torn too.
    """
    read = LogRead()
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY)
    except FileNotFoundError:
        return read
    with os.fdopen(fd, "rb") as f:
        for lineno, raw in enumerate(f, start=1):
            if not raw.strip():
                continue
            try:
                entry = json.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError):
                entry = None
            if not isinstance(entry, dict):
                what = "not a JSON log entry"
            elif not required_keys <= entry.keys():
                what = f"a log entry without {', '.join(sorted(required_keys - entry.keys()))}"
            else:
                read.entries.append(entry)
                continue
            line = raw.decode("utf-8", "replace").strip()
            read.torn.append(f"{path}:{lineno}: {what} (repair or remove that line): "
                             f"{line[:200]}")
    return read


def parse_since(since: str) -> datetime:
    """Parse a duration string like '1h', '7d', '30m' into a cutoff datetime."""
    if not since:
        raise ValueError("Duration string must not be empty")
    unit = since[-1]
    try:
        value = int(since[:-1])
    except ValueError:
        raise ValueError(f"Invalid duration: {since!r} (expected e.g. '1h', '7d', '30m')")
    now = datetime.now(timezone.utc)
    if unit == "m":
        return now - timedelta(minutes=value)
    elif unit == "h":
        return now - timedelta(hours=value)
    elif unit == "d":
        return now - timedelta(days=value)
    raise ValueError(f"Unknown unit '{unit}' in duration '{since}' (use m/h/d)")


def filter_log_entries(
    entries: list[dict[str, Any]],
    project: str | None = None,
    component: str | None = None,
    level: str | None = None,
    since: str | None = None,
    tail: int | None = None,
) -> list[dict[str, Any]]:
    """Filter log entries by project, component, level, and time."""
    result = entries

    if project:
        result = [e for e in result if e.get("project") == project]
    if component:
        result = [e for e in result if e.get("component") == component]
    if level:
        result = [e for e in result if e.get("level") == level]
    if since:
        cutoff = parse_since(since)
        cutoff_str = cutoff.strftime("%Y-%m-%dT%H:%M:%S")
        result = [e for e in result if e.get("ts", "") >= cutoff_str]
    if tail is not None:
        result = result[len(result) - tail:] if tail else []

    return result


def query_log(
    paths: BoxPaths,
    project: str | None = None,
    component: str | None = None,
    level: str | None = None,
    since: str | None = None,
    tail: int | None = None,
    required_keys: frozenset[str] = frozenset(),
) -> LogRead:
    """The one reader of the operational log (`log`, health, the MCP log
    tool, the API's oplog.query): filtered entries, oldest first, across the
    active log and the archives the query needs, with every torn line in the
    files it read.

    Files are read newest first: all of those a ``since`` window reaches
    back into, or every one without it, stopping early once ``tail``
    entries match. A file that cannot be read raises OSError.
    """
    cutoff = parse_since(since) if since else None
    chunks: list[list[dict[str, Any]]] = []
    torn: list[list[str]] = []
    matched = 0
    for path in reversed(log_files(paths.log_file, cutoff)):
        read = parse_log_file(path, required_keys)
        chunk = filter_log_entries(read.entries, project=project,
                                   component=component, level=level, since=since)
        chunks.append(chunk)
        torn.append(read.torn)
        matched += len(chunk)
        if tail is not None and matched >= tail:
            break
    entries = [e for chunk in reversed(chunks) for e in chunk]
    return LogRead(filter_log_entries(entries, tail=tail),
                   [t for file_torn in reversed(torn) for t in file_torn])


def _format_human(entry: dict[str, Any]) -> str:
    """Format a log entry for human reading."""
    ts = line(str(entry.get("ts", "")), 19)
    level = line(str(entry.get("level", "info")), 10).upper()
    component = entry.get("component", "")
    project = entry.get("project")
    # A message of several lines keeps them, each indented under the first.
    msg = clean(str(entry.get("msg", "")), MESSAGE_LIMIT).replace("\n", "\n    ")
    scope = line(f"{component}:{project}" if project else component, 200)
    return f"{ts} {level:5s} {scope} {msg}"


def run_log(
    paths: BoxPaths,
    *,
    project: str | None = None,
    component: str | None = None,
    level: str | None = None,
    since: str | None = None,
    tail: int | None = 50,
    as_json: bool = False,
    containers: bool = False,
) -> int:
    """Execute the log command. Returns 0, or 1 when a log file it read has
    torn lines: each is a WARNING on stderr, after the entries."""
    read = query_log(paths, project=project, component=component,
                     level=level, since=since, tail=tail)
    return show_log(paths, read, project=project, tail=tail, as_json=as_json, containers=containers)


def show_log(paths: BoxPaths, read: LogRead, *, project: str | None, tail: int | None,
             as_json: bool, containers: bool) -> int:
    """Print what was read. Returns 0, or 1 when lines of it are torn."""
    filtered = read.entries

    if not filtered:
        if not as_json:
            print("No log entries found.")
    else:
        for entry in filtered:
            if as_json:
                print(json.dumps(entry, default=str))
            else:
                print(_format_human(entry))

    if containers and project:
        from boxmunge.docker import DockerError
        from boxmunge.log_merge import compose_logs_merged, format_cli
        project_dir = paths.project_dir(project)
        if project_dir.exists():
            compose_files = ["compose.yml"]
            override = paths.project_compose_override(project)
            if override.exists():
                compose_files.append("compose.boxmunge.yml")
            try:
                docker_tail = 50 if tail is None else tail
                output = format_cli(compose_logs_merged(
                    project_dir, tail=docker_tail,
                    compose_files=compose_files, project_name=project))
                if output:
                    print(f"\n--- Container logs for {project} ---")
                    print(clean(output, None))
            except DockerError as e:
                print(f"WARN: Could not fetch container logs: {e}",
                      file=sys.stderr)

    for torn in read.torn:
        print(f"WARNING: {torn}", file=sys.stderr)
    return 1 if read.torn else 0


def parse_log(args: list[str], paths: BoxPaths) -> dict[str, Any]:
    """run_log's options from the command line; a usage error exits."""
    from boxmunge.commands.argv import (
        parse_args, require_project_name, usage_error,
    )
    parsed = parse_args(
        "log", args,
        flags={"--json", "--all", "--containers"},
        options={"--project", "--component", "--level", "--since", "--tail"},
    )
    project = parsed.get("--project")
    if project is not None:
        require_project_name("log", project, paths=paths)
    if parsed.has("--containers") and project is None:
        usage_error("log", "--containers needs --project <name>: it reads that "
                           "project's container logs")
    since = parsed.get("--since")
    if since is not None:
        try:
            parse_since(since)
        except ValueError as e:
            usage_error("log", str(e))
    tail: int | None = 50
    raw_tail = parsed.get("--tail")
    if raw_tail is not None:
        if parsed.has("--all"):
            usage_error("log", "--tail and --all are mutually exclusive")
        if not raw_tail.isdigit():
            usage_error("log", f"--tail must be a whole number, got {raw_tail!r}")
        tail = int(raw_tail)
    if parsed.has("--all"):
        tail = None

    return {"project": project, "component": parsed.get("--component"), "level": parsed.get("--level"),
            "since": since, "tail": tail, "as_json": parsed.has("--json"),
            "containers": parsed.has("--containers")}


def cmd_log(args: list[str]) -> None:
    """CLI entry point for log command."""
    paths = BoxPaths()
    sys.exit(run_log(paths, **parse_log(args, paths)))
