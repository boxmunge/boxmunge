# SPDX-License-Identifier: Apache-2.0
"""One Docker json-file log segment, read line by line without trust.

dockerd writes each log entry as one JSON object on one line:
`{"log":"...","stream":"stdout","time":"2026-12-07T04:30:00.123456789Z"}`.
What a container prints is inside the `log` string, escaped by dockerd, so a
container cannot forge a line, a newline or a time. A line here is one of:

- BLANK: nothing but spaces before its newline: an entry the scrub blanked.
- an ENTRY: a JSON object with an RFC 3339 `time` (with a zone, after 2000),
  and only the keys dockerd writes (`log`, `stream`, `time`, `attrs`).
- TORN: it begins or ends with a space but is not blank. dockerd begins
  every line with `{` and ends it with `}`, so this is a blank the scrub began
  and did not finish: a process stopped part-way through a write leaves the
  front blanked, a power cut before the data reached the disk can leave any
  page of it, so the back too. It is finished wherever it sits before the
  scan stops (the scrub blanks only lines before the first young one), except
  while a hold keeps some of the segment's lines (`keep`): then it is left.
- anything else: unexpected (a format change, a damaged file). Nothing at or
  after it is touched, and the caller reports it.

A scan walks the segment from its start and stops at the first entry not
older than the cutoff: an entry is never blanked unless every entry before
it was older than the cutoff too (or kept by a hold, `keep`), so a clock
that stepped back or interleaved streams can only keep more. It stops also
at an incomplete last line (dockerd is writing it) and at the end of what
was there when the segment was opened.

The scan gives the byte ranges to blank, in runs of whole lines of at most
RUN_LIMIT bytes, each with the SHA-256 of the bytes planned, which the
scrub checks again just before it writes (scrub.py).
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from boxmunge.retention.rows import parse_time

LINE_LIMIT = 1 << 20           # dockerd splits at 16 KiB; escaping can grow it some
RUN_LIMIT = 4 << 20            # bytes checked and written at once
_KEYS = frozenset({"log", "stream", "time", "attrs"})
_STREAMS = ("stdout", "stderr")
_EARLIEST = datetime(2000, 1, 1, tzinfo=timezone.utc)


class Unexpected(ValueError):
    """A line that is not dockerd's json-file format."""


@dataclass(frozen=True)
class Entry:
    time: float
    raw_time: str
    stream: str
    log: str


def entry(line: bytes) -> Entry:
    """The entry on a line (without its newline). Raises Unexpected."""
    try:
        doc = json.loads(line)
    except (ValueError, RecursionError) as e:
        raise Unexpected(f"not JSON ({type(e).__name__})") from e
    if not isinstance(doc, dict) or not set(doc) <= _KEYS or "time" not in doc:
        raise Unexpected("not a json-file entry (keys)")
    stream, log = doc.get("stream", "stdout"), doc.get("log", "")
    if stream not in _STREAMS or not isinstance(log, str):
        raise Unexpected("not a json-file entry (stream or log)")
    try:
        when = parse_time(doc["time"])
    except ValueError as e:
        raise Unexpected("its time cannot be read") from e
    if when < _EARLIEST:
        raise Unexpected("its time is before 2000: undated")
    return Entry(when.timestamp(), doc["time"], stream, log)


@dataclass
class Scan:
    runs: list[tuple[int, int, str]] = field(default_factory=list)  # (offset, length, sha256)
    lines: int = 0                 # entries to blank
    first: float | None = None     # oldest entry to blank
    last: float | None = None      # newest entry to blank
    kept: int = 0                  # entries past the cutoff kept by `keep`
    kept_first: float | None = None
    entries: int = 0               # entries read (blanked, kept, or the young one)
    young: Entry | None = None     # the first entry not past the cutoff: the scan stopped there
    newest: float | None = None    # newest entry read
    unexpected: str | None = None  # why the scan stopped at an unexpected line
    partial: bool = False          # stopped at an incomplete last line
    torn: bool = False             # a half-blanked line is finished now
    _open: list = field(default_factory=list)   # the run being built: [offset, length, hash]

    @property
    def nbytes(self) -> int:
        return sum(length for _, length, _ in self.runs)

    @property
    def whole(self) -> bool:
        """Every line read is gone or goes: the segment can be removed whole
        (a closed segment only; the caller judges that)."""
        return (self.young is None and self.unexpected is None and not self.partial
                and self.kept == 0)

    def _blank(self, offset: int, line: bytes) -> None:
        run = self._open
        if run and (run[0] + run[1] != offset or run[1] + len(line) > RUN_LIMIT):
            self._close()
            run = self._open
        if not run:
            run.extend([offset, 0, hashlib.sha256()])
        run[1] += len(line)
        run[2].update(line)

    def _close(self) -> None:
        if self._open:
            offset, length, digest = self._open
            self.runs.append((offset, length, digest.hexdigest()))
            self._open.clear()


def _lines(chunks: Iterable[bytes]):
    """(offset, line with its newline) for each complete line; then
    (offset, rest) for an incomplete last line, if any. Raises Unexpected
    for a line over LINE_LIMIT."""
    pending, start = b"", 0
    for chunk in chunks:
        pending += chunk
        at = 0
        while True:
            nl = pending.find(b"\n", at)
            if nl < 0:
                break
            yield start + at, pending[at:nl + 1]
            at = nl + 1
        pending, start = pending[at:], start + at
        if len(pending) > LINE_LIMIT:
            raise Unexpected(f"a line at byte {start} is over {LINE_LIMIT >> 10} KiB")
    if pending:
        yield start, pending


def scan(chunks: Iterable[bytes], cutoff: float,
         keep: Callable[[Entry], bool] | None = None) -> Scan:
    """Read a segment's bytes (`chunks`, from offset 0) and plan its blanking."""
    out = Scan()
    try:
        for offset, line in _lines(chunks):
            if not line.endswith(b"\n"):
                out.partial = True
                break
            body = line[:-1]
            if not body.strip(b" "):
                continue                                   # BLANK
            if body.startswith(b" ") or body.endswith(b" "):
                if keep is None:                           # TORN: finish what was begun,
                    out.torn = True                        # but not while a hold keeps
                    out._blank(offset, line)               # lines: it may be one of them,
                else:                                      # so the segment is not whole
                    out.kept += 1
                continue
            try:
                e = entry(body)
            except Unexpected as why:
                out.unexpected = f"line at byte {offset}: {why}"
                break
            out.entries += 1
            out.newest = e.time if out.newest is None else max(out.newest, e.time)
            if e.time >= cutoff:
                out.young = e
                break
            if keep is not None and keep(e):
                out.kept += 1
                out.kept_first = e.time if out.kept_first is None else out.kept_first
                continue
            out.lines += 1
            out.first = e.time if out.first is None else out.first
            out.last = e.time
            out._blank(offset, line)
    except Unexpected as why:
        out.unexpected = str(why)
    out._close()
    return out


def blanked(data: bytes) -> bytes:
    """`data` (whole lines) with every byte but the newlines made a space."""
    return data.translate(_TO_SPACE)


_TO_SPACE = bytes(10 if b == 10 else 32 for b in range(256))
