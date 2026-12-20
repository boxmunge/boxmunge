# SPDX-License-Identifier: Apache-2.0
"""One time-ordered stream from `docker compose logs`.

`compose logs --tail N` prints each container's last N lines as its own chunk,
so a multi-service project reads out of order. Capturing with `--timestamps`
(Docker's receive time, RFC3339Nano, prefixed to each message) lets us
merge-sort the chunks and keep the newest N lines overall.

Raw line shape: ``web-1  | 2026-12-09T10:11:12.123456789Z message``. A line
with no parseable timestamp (a continuation, or an unprefixed compose note)
is attached to the preceding entry of its service (unprefixed: of the stream).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from boxmunge import docker
from boxmunge.safe_text import clean

# Every character str.splitlines() treats as a line break. Container text must
# never become a second log line, whoever splits the output later.
_BREAKS = re.compile("[\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
_LINE = re.compile(
    r"^(?:(?P<svc>\S+)\s+\| )?"
    r"(?:(?P<sec>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(?P<frac>\d{1,9}))?Z )?"
    r"(?P<msg>.*)$", re.DOTALL)


@dataclass
class LogEntry:
    service: str
    time: str                    # "YYYY-MM-DD HH:MM:SS.mmm" (UTC), the sort key's display form
    key: str                     # sec + 9-digit fraction; plain string order is time order
    message: str                 # the whole line when it has no timestamp or prefix to split
    continuation: list[str] = field(default_factory=list)


def parse_compose_logs(raw: str) -> list[LogEntry]:
    """Entries in input order; continuation lines folded into their entry."""
    entries: list[LogEntry] = []
    last_by_service: dict[str, LogEntry] = {}
    for line in raw.split("\n"):
        if not line:
            continue
        m = _LINE.match(line)
        svc, sec = m["svc"], m["sec"]
        if sec is None:
            owner = last_by_service.get(svc) if svc else (entries[-1] if entries else None)
            if owner is not None:
                owner.continuation.append(m["msg"] if svc else line)
                continue
            # Nothing earlier to attach to: sorts first, keeps its text.
            entry = LogEntry(svc or "", "", "", line)
        else:
            frac = (m["frac"] or "").ljust(9, "0")
            entry = LogEntry(svc or "", f"{sec.replace('T', ' ')}.{frac[:3]}",
                             f"{sec}.{frac}", m["msg"])
        entries.append(entry)
        if svc:
            last_by_service[svc] = entry
    return entries


def merge_tail(raw: str, tail: int) -> list[LogEntry]:
    """The newest `tail` entries across all services, oldest first (stable)."""
    return sorted(parse_compose_logs(raw), key=lambda e: e.key)[-tail:]


def _one_line(text: str) -> str:
    """*text* as visible text on one physical line: line-break characters
    become spaces, escape sequences and control characters are removed."""
    return clean(_BREAKS.sub(" ", text), None)


def format_api(entries: list[LogEntry]) -> str:
    """Time first: ``2026-12-09 10:11:12.123 web-1  | message``. Continuation
    lines are indented under the message so the time column stays clean."""
    out: list[str] = []
    for e in entries:
        out.append(f"{e.time} {_one_line(e.service)}  | {_one_line(e.message)}"
                   if e.time else _one_line(e.message))
        out.extend(f"    {_one_line(c)}" for c in e.continuation)
    return "".join(f"{line}\n" for line in out)


def format_cli(entries: list[LogEntry]) -> str:
    """Service, time, message: ``web-1  | 10:11:12.123  message`` with the
    date shown (MM-DD) so a multi-day tail stays readable."""
    out: list[str] = []
    for e in entries:
        stamp = e.time[5:] if e.time else ""
        out.append(f"{_one_line(e.service)}  | {stamp}  {_one_line(e.message)}"
                   if e.time else _one_line(e.message))
        out.extend(f"    {_one_line(c)}" for c in e.continuation)
    return "".join(f"{line}\n" for line in out)


def compose_logs_merged(project_dir: Path, service: str | None = None,
                        tail: int = 100, *, project_name: str,
                        **kwargs) -> list[LogEntry]:
    """compose_logs_capture's kwargs; compose's --tail is per container, so ask
    for `tail` from each and trim after merging."""
    raw = docker.compose_logs_capture(project_dir, service=service, tail=tail,
                               timestamps=True, project_name=project_name, **kwargs)
    return merge_tail(raw, tail)
